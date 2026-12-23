#include "crypto/Hkdf.h"
#include "crypto/Secret.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <new>
#include <optional>
#include <ostream>
#include <span>
#include <string>
#include <type_traits>
#include <utility>

namespace pp::crypto {
namespace {

using Key = SecretArray<32>;

// A secret never becomes text or plain bytes by accident, is never unset by default, and is copied only by a call.
template <class T>
concept Streams = requires(std::ostream& out, const T& value) { out << value; };
template <class T>
concept Secret = !std::is_default_constructible_v<T> && !std::is_copy_constructible_v<T> &&
                 !std::is_copy_assignable_v<T> && std::is_nothrow_move_constructible_v<T> &&
                 std::is_nothrow_move_assignable_v<T> && !Streams<T> && !std::is_convertible_v<T, ByteVector> &&
                 !std::is_convertible_v<T, std::span<const uint8_t>> && !std::is_convertible_v<T, std::string>;
static_assert(Secret<Key>);
static_assert(Secret<SecretArray<1>>);
static_assert(Secret<SecretBytes>);

constexpr uint8_t kByte = 0xA7;

ByteVector Pattern(size_t size) {
  return ByteVector(size, kByte);
}

bool Holds(std::span<const unsigned char> bytes, std::span<const uint8_t> secret) {
  return std::search(bytes.begin(), bytes.end(), secret.begin(), secret.end()) != bytes.end();
}

TEST(SecretArrayTest, FilledHoldsWhatTheFillWrote) {
  const auto key = Key::Filled([](std::span<uint8_t, 32> out) {
    std::fill(out.begin(), out.end(), kByte);
    return true;
  });
  ASSERT_TRUE(key.has_value());
  EXPECT_TRUE(key->IsSet());
  EXPECT_EQ(ByteVector(key->View().begin(), key->View().end()), Pattern(32));
}

TEST(SecretArrayTest, ARefusedDerivationGivesNoKey) {
  // HkdfSha256 refuses an empty ikm and zeroes its output: an all-zero key must not come out of it.
  const ByteVector no_ikm;
  const auto key = Key::Filled([&](std::span<uint8_t> out) { return HkdfSha256({}, no_ikm, {}, out); });
  EXPECT_FALSE(key.has_value());

  const ByteVector ikm(22, 0x0b);
  const auto derived = Key::Filled([&](std::span<uint8_t> out) { return HkdfSha256({}, ikm, {}, out); });
  ASSERT_TRUE(derived.has_value());
  EXPECT_TRUE(derived->IsSet());
}

TEST(SecretArrayTest, CopyOfTakesExactlyNBytes) {
  EXPECT_FALSE(Key::CopyOf(Pattern(31)).has_value());
  EXPECT_FALSE(Key::CopyOf(Pattern(33)).has_value());
  const auto key = Key::CopyOf(Pattern(32));
  ASSERT_TRUE(key.has_value());
  EXPECT_EQ(ByteVector(key->View().begin(), key->View().end()), Pattern(32));
}

TEST(SecretArrayTest, RandomValuesAreSetAndDiffer) {
  const Key a = Key::Random();
  const Key b = Key::Random();
  EXPECT_TRUE(a.IsSet());
  EXPECT_FALSE(a == b);
}

TEST(SecretArrayTest, AMovedFromValueIsUnsetNotZero) {
  Key from = Key::Random();
  const Key to(std::move(from));
  EXPECT_TRUE(to.IsSet());
  EXPECT_FALSE(from.IsSet()); // NOLINT(bugprone-use-after-move): unset on purpose
  EXPECT_TRUE(from.View().empty()) << "a function that needs 32 bytes refuses it";
  EXPECT_FALSE(from == *Key::CopyOf(ByteVector(32, 0))) << "unset is not the all-zero key";

  Key assigned = Key::Random();
  Key source = Key::Random();
  const Key expected = source.Copy();
  assigned = std::move(source);
  EXPECT_TRUE(assigned == expected);
  EXPECT_FALSE(source.IsSet()); // NOLINT(bugprone-use-after-move): unset on purpose
}

TEST(SecretArrayTest, ACopyIsEqualAndOutlivesItsSource) {
  std::optional<Key> source = Key::Random();
  const Key copy = source->Copy();
  EXPECT_TRUE(copy == *source);
  const ByteVector bytes(copy.View().begin(), copy.View().end());
  source.reset();
  EXPECT_EQ(ByteVector(copy.View().begin(), copy.View().end()), bytes);
}

TEST(SecretArrayTest, EqualityIsByTheBytes) {
  EXPECT_TRUE(*Key::CopyOf(Pattern(32)) == *Key::CopyOf(Pattern(32)));
  ByteVector other = Pattern(32);
  other[31] ^= 1;
  EXPECT_FALSE(*Key::CopyOf(Pattern(32)) == *Key::CopyOf(other));
}

// The array lives inside the object: after a move or a move-assign, and once destroyed, its storage holds no byte.
TEST(SecretArrayTest, ItsOwnStorageHoldsNoByteOnceMovedFromOrDestroyed) {
  const ByteVector secret = Pattern(32);

  alignas(Key) unsigned char moved[sizeof(Key)];
  auto* from = new (moved) Key(*Key::CopyOf(secret));
  const Key to(std::move(*from));
  EXPECT_FALSE(Holds(moved, secret)) << "moved from";
  from->~Key();

  alignas(Key) unsigned char assigned[sizeof(Key)];
  from = new (assigned) Key(*Key::CopyOf(secret));
  Key target = Key::Random();
  target = std::move(*from);
  EXPECT_FALSE(Holds(assigned, secret)) << "move-assigned from"; // before the destructor, which would hide it
  from->~Key();

  alignas(Key) unsigned char destroyed[sizeof(Key)];
  from = new (destroyed) Key(*Key::CopyOf(secret));
  from->~Key();
  EXPECT_FALSE(Holds(destroyed, secret)) << "destroyed";

  EXPECT_TRUE(to == target);
}

TEST(SecretBytesTest, EachWayInHoldsTheBytes) {
  const auto filled = SecretBytes::Filled(40, [](std::span<uint8_t> out) {
    std::fill(out.begin(), out.end(), kByte);
    return true;
  });
  ASSERT_TRUE(filled.has_value());
  EXPECT_EQ(filled->size(), 40u);
  EXPECT_EQ(ByteVector(filled->View().begin(), filled->View().end()), Pattern(40));

  EXPECT_TRUE(SecretBytes::CopyOf(Pattern(40)) == *filled);
  EXPECT_TRUE(SecretBytes::Take(Pattern(40)) == *filled);
  EXPECT_TRUE(filled->Copy() == *filled);

  const SecretBytes random = SecretBytes::Random(40);
  EXPECT_EQ(random.size(), 40u);
  EXPECT_FALSE(random == SecretBytes::Random(40));
}

TEST(SecretBytesTest, BytesAFillLeavesAreZeroNotAnOldBlocks) {
  for (int round = 0; round < 8; ++round) {
    {
      const ByteVector freed_unwiped(40, kByte); // a block the allocator may hand out next
    }
    const auto filled = SecretBytes::Filled(40, [](std::span<uint8_t> out) {
      out[0] = 1; // writes one byte of 40
      return true;
    });
    ASSERT_TRUE(filled.has_value());
    ByteVector expected(40, 0);
    expected[0] = 1;
    EXPECT_EQ(ByteVector(filled->View().begin(), filled->View().end()), expected) << "round " << round;
  }
}

TEST(SecretBytesTest, ARefusedOrEmptyFillGivesNothing) {
  EXPECT_FALSE(SecretBytes::Filled(40, [](std::span<uint8_t>) { return false; }).has_value());
  EXPECT_FALSE(SecretBytes::Filled(0, [](std::span<uint8_t>) { return true; }).has_value());
  EXPECT_FALSE(SecretBytes::CopyOf({}).IsSet());
  EXPECT_FALSE(SecretBytes::Take({}).IsSet());
  EXPECT_FALSE(SecretBytes::Random(0).IsSet());
}

TEST(SecretBytesTest, AMovedFromValueIsUnset) {
  SecretBytes from = SecretBytes::CopyOf(Pattern(40));
  const SecretBytes to(std::move(from));
  EXPECT_FALSE(from.IsSet()); // NOLINT(bugprone-use-after-move): unset on purpose
  EXPECT_TRUE(from.View().empty());
  EXPECT_EQ(to.size(), 40u);

  SecretBytes assigned = SecretBytes::Random(8);
  assigned = SecretBytes::CopyOf(Pattern(40));
  EXPECT_TRUE(assigned == to);
}

TEST(SecretBytesTest, DifferentLengthsAreUnequal) {
  EXPECT_FALSE(SecretBytes::CopyOf(Pattern(40)) == SecretBytes::CopyOf(Pattern(41)));
}

TEST(SecretBytesTest, TakeEmptiesTheVector) {
  ByteVector bytes = Pattern(40);
  const SecretBytes taken = SecretBytes::Take(std::move(bytes));
  EXPECT_TRUE(bytes.empty()); // NOLINT(bugprone-use-after-move): emptied on purpose
  EXPECT_EQ(taken.size(), 40u);
}

// A short text lives inside the string object; a move leaves its bytes there past a size of zero.
TEST(WipeWholeTest, AStringItWasMovedOutOfHoldsNoByte) {
  const std::string pin = "739518";
  const std::span<const uint8_t> tail(reinterpret_cast<const uint8_t*>(pin.data()) + 1, pin.size() - 1);

  alignas(std::string) unsigned char unwiped[sizeof(std::string)];
  auto* text = new (unwiped) std::string(pin);
  std::string kept = std::move(*text);
  text->~basic_string();
  if (!Holds(unwiped, tail)) {
    GTEST_SKIP() << "this library's move leaves no bytes behind: nothing to check";
  }

  alignas(std::string) unsigned char wiped[sizeof(std::string)];
  text = new (wiped) std::string(pin);
  kept = std::move(*text);
  WipeWhole(*text);
  EXPECT_TRUE(text->empty());
  text->~basic_string();
  EXPECT_FALSE(Holds(wiped, tail));
  EXPECT_EQ(kept, pin);
}

} // namespace
} // namespace pp::crypto
