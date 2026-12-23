#include "crypto/Hkdf.h"
#include "crypto/SodiumUtil.h"

#include <gtest/gtest.h>
#include <sodium.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace pp::crypto {
namespace {

ByteVector Counting(uint8_t first, size_t count) {
  ByteVector bytes(count);
  for (size_t i = 0; i < count; ++i) {
    bytes[i] = static_cast<uint8_t>(first + i);
  }
  return bytes;
}

std::string Derive(const ByteVector& salt, const ByteVector& ikm, const ByteVector& info, size_t length) {
  ByteVector out(length);
  EXPECT_TRUE(HkdfSha256(salt, ikm, info, out));
  return BytesToHex(out);
}

// RFC 5869 appendix A, the SHA-256 cases.
TEST(HkdfSha256Test, Rfc5869Case1Basic) {
  EXPECT_EQ(Derive(Counting(0x00, 13), ByteVector(22, 0x0b), Counting(0xf0, 10), 42),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
}

TEST(HkdfSha256Test, Rfc5869Case2LongerInputsAndOutput) {
  EXPECT_EQ(Derive(Counting(0x60, 80), Counting(0x00, 80), Counting(0xb0, 80), 82),
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09"
            "da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87");
}

TEST(HkdfSha256Test, Rfc5869Case3NoSaltNoInfo) {
  EXPECT_EQ(Derive({}, ByteVector(22, 0x0b), {}, 42),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8");
}

// The bytes are libsodium's crypto_kdf_hkdf_sha256_extract + _expand for every input size around a block and every
// output size around a 32-byte block, up to the longest output.
TEST(HkdfSha256Test, BytesAreLibsodiums) {
  EnsureSodiumInit();
  for (const size_t input_size : {0u, 1u, 32u, 63u, 64u, 65u, 200u}) {
    const ByteVector salt = Counting(0x11, input_size);
    const ByteVector ikm = Counting(0x22, input_size == 0 ? 1 : input_size);
    const ByteVector info = Counting(0x33, input_size);
    uint8_t prk[crypto_kdf_hkdf_sha256_KEYBYTES];
    // libsodium declares the salt pointer non-null even for an empty salt.
    const uint8_t no_salt = 0;
    ASSERT_EQ(
        crypto_kdf_hkdf_sha256_extract(prk, salt.empty() ? &no_salt : salt.data(), salt.size(), ikm.data(), ikm.size()),
        0);
    for (const size_t out_size : std::vector<size_t>{1, 16, 31, 32, 33, 64, 100, kHkdfSha256MaxOutBytes}) {
      ByteVector expected(out_size);
      ASSERT_EQ(crypto_kdf_hkdf_sha256_expand(expected.data(), expected.size(),
                                              reinterpret_cast<const char*>(info.data()), info.size(), prk),
                0);
      ByteVector out(out_size);
      ASSERT_TRUE(HkdfSha256(salt, ikm, info, out));
      EXPECT_EQ(out, expected) << "input " << input_size << ", output " << out_size;
    }
  }
}

TEST(HkdfSha256Test, AShorterOutputIsThePrefixOfALongerOne) {
  const ByteVector salt = Counting(0, 13);
  const ByteVector ikm(22, 0x0b);
  const ByteVector info = Counting(0xf0, 10);
  std::array<uint8_t, 16> short_key{};
  std::array<uint8_t, 32> long_key{};
  ASSERT_TRUE(HkdfSha256(salt, ikm, info, short_key));
  ASSERT_TRUE(HkdfSha256(salt, ikm, info, long_key));
  EXPECT_TRUE(std::equal(short_key.begin(), short_key.end(), long_key.begin()));
}

TEST(HkdfSha256Test, RefusesAnEmptyOrTooLongOutput) {
  const ByteVector ikm(22, 0x0b);
  ByteVector none;
  EXPECT_FALSE(HkdfSha256({}, ikm, {}, none));
  ByteVector longest(kHkdfSha256MaxOutBytes);
  EXPECT_TRUE(HkdfSha256({}, ikm, {}, longest));
  ByteVector too_long(kHkdfSha256MaxOutBytes + 1, 0xaa);
  EXPECT_FALSE(HkdfSha256({}, ikm, {}, too_long));
  EXPECT_EQ(too_long, ByteVector(kHkdfSha256MaxOutBytes + 1, 0)) << "a refused output is zeroed";
}

TEST(HkdfSha256Test, RefusesAnEmptyIkm) {
  std::array<uint8_t, 32> out{};
  out.fill(0xaa);
  EXPECT_FALSE(HkdfSha256(Counting(0, 13), {}, Counting(0xf0, 10), out));
  EXPECT_EQ(out, (std::array<uint8_t, 32>{})) << "a refused output is zeroed";
  EXPECT_TRUE(HkdfSha256({}, ByteVector(1, 0), {}, out)) << "one byte is a secret, if a poor one";
}

TEST(HkdfSha256Test, RefusesAnOutputThatOverlapsAnInput) {
  ByteVector buffer = Counting(0, 96);
  const std::span<uint8_t> all(buffer);
  const std::span<uint8_t> out = all.subspan(32, 32);
  const std::span<uint8_t> ikm = all.subspan(64, 8);
  EXPECT_FALSE(HkdfSha256(all.subspan(0, 33), ikm, {}, out)) << "salt runs into out";
  EXPECT_FALSE(HkdfSha256({}, all.subspan(63, 10), {}, out)) << "ikm starts inside out";
  EXPECT_FALSE(HkdfSha256({}, ikm, all.subspan(40, 4), out)) << "info inside out";
  EXPECT_EQ(ByteVector(out.begin(), out.end()), ByteVector(32, 0)) << "a refused output is zeroed";
  EXPECT_TRUE(HkdfSha256(all.subspan(0, 32), all.subspan(64, 32), {}, out)) << "touching is not overlapping";
}

} // namespace
} // namespace pp::crypto
