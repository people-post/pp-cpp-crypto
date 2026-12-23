// Secret bytes on the heap must be wiped before their block is freed. Reading memory after it is freed is undefined,
// so this binary's operator delete looks at each block just before it goes: while a test watches, a block that still
// holds the test's pattern is counted. The first test shows the check sees bytes freed unwiped.
//
// Linux only (malloc_usable_size), and not under a sanitizer, which brings its own allocator; elsewhere it skips. In CI
// the Linux leg of the `build` job runs it: keep that leg free of sanitizers, or this test stops checking without
// failing.
#include "crypto/Secret.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__) || defined(__SANITIZE_MEMORY__)
#define PP_SECRET_WIPE_SANITIZED 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || __has_feature(memory_sanitizer)
#define PP_SECRET_WIPE_SANITIZED 1
#endif
#endif

#if defined(__linux__) && !defined(PP_SECRET_WIPE_SANITIZED)
#define PP_SECRET_WIPE_WATCH 1
#include <cstdlib>
#include <malloc.h>
#include <new>
#endif

namespace pp::crypto {
namespace {

constexpr uint8_t kByte = 0xA7;
constexpr size_t kRun = 24; // shorter than every secret below, longer than any chance run

// While watching: how many freed blocks still held kRun bytes of kByte in a row.
thread_local bool g_watching = false;
thread_local int g_unwiped = 0;

#ifdef PP_SECRET_WIPE_WATCH
void InspectBeforeFree(const void* block, const size_t size) {
  if (!g_watching || block == nullptr) {
    return;
  }
  const auto* bytes = static_cast<const uint8_t*>(block);
  size_t run = 0;
  for (size_t i = 0; i < size; ++i) {
    run = bytes[i] == kByte ? run + 1 : 0;
    if (run == kRun) {
      ++g_unwiped;
      return;
    }
  }
}
#endif

/** Counts unwiped blocks freed inside its scope. */
class WatchFrees {
public:
  WatchFrees() {
    g_unwiped = 0;
    g_watching = true;
  }
  ~WatchFrees() { g_watching = false; }
  WatchFrees(const WatchFrees&) = delete;
  WatchFrees& operator=(const WatchFrees&) = delete;
  int Unwiped() const { return g_unwiped; }
};

} // namespace
} // namespace pp::crypto

#ifdef PP_SECRET_WIPE_WATCH
void* operator new(const std::size_t size) {
  if (void* block = std::malloc(size == 0 ? 1 : size)) {
    return block;
  }
  throw std::bad_alloc();
}
void* operator new[](const std::size_t size) {
  return ::operator new(size);
}
void operator delete(void* block) noexcept {
  pp::crypto::InspectBeforeFree(block, block ? malloc_usable_size(block) : 0);
  std::free(block);
}
void operator delete(void* block, const std::size_t size) noexcept {
  pp::crypto::InspectBeforeFree(block, size);
  std::free(block);
}
void operator delete[](void* block) noexcept {
  ::operator delete(block);
}
void operator delete[](void* block, std::size_t) noexcept {
  ::operator delete(block);
}
#endif

namespace pp::crypto {
namespace {

class SecretWipeTest : public ::testing::Test {
protected:
  void SetUp() override {
#ifndef PP_SECRET_WIPE_WATCH
    GTEST_SKIP() << "needs Linux and no sanitizer allocator";
#endif
  }
};

TEST_F(SecretWipeTest, TheCheckSeesBytesFreedUnwiped) {
  WatchFrees watch;
  {
    const ByteVector plain(40, kByte);
  }
  EXPECT_EQ(watch.Unwiped(), 1);
}

TEST_F(SecretWipeTest, SecretBytesLeaveNoByteWhenDestroyedOrAssignedOver) {
  const ByteVector plain(40, kByte); // freed after the watch ends
  WatchFrees watch;
  {
    const SecretBytes destroyed = SecretBytes::CopyOf(plain);
    const SecretBytes copy = destroyed.Copy();
    SecretBytes assigned = SecretBytes::CopyOf(plain);
    assigned = SecretBytes::Random(40); // the old block goes here
    SecretBytes moved = SecretBytes::CopyOf(plain);
    const SecretBytes to = std::move(moved);
  }
  EXPECT_EQ(watch.Unwiped(), 0);
}

TEST_F(SecretWipeTest, ARefusedFillLeavesNoByte) {
  WatchFrees watch;
  const auto refused = SecretBytes::Filled(40, [](std::span<uint8_t> out) {
    std::fill(out.begin(), out.end(), kByte);
    return false;
  });
  EXPECT_FALSE(refused.has_value());
  EXPECT_EQ(watch.Unwiped(), 0);
}

TEST_F(SecretWipeTest, TakeLeavesNoByteInTheVectorEvenPastItsSize) {
  WatchFrees watch;
  {
    ByteVector bytes(64, kByte);
    bytes.resize(32); // bytes 32..63 stay in the block, past the size
    const SecretBytes taken = SecretBytes::Take(std::move(bytes));
    EXPECT_EQ(taken.size(), 32u);
  }
  EXPECT_EQ(watch.Unwiped(), 0);
}

TEST_F(SecretWipeTest, WipeWholeReachesAVectorsSpareCapacity) {
  WatchFrees watch;
  {
    ByteVector bytes(64, kByte);
    bytes.resize(8);
    WipeWhole(bytes);
  }
  EXPECT_EQ(watch.Unwiped(), 0);
}

} // namespace
} // namespace pp::crypto
