#include "crypto/Sha256.h"
#include "crypto/SodiumUtil.h"

#include <gtest/gtest.h>
#include <sodium.h>

#include <string>

namespace pp::crypto {
namespace {

ByteVector Bytes(const std::string& text) {
  return ByteVector(text.begin(), text.end());
}

std::string Hex(const Sha256::Digest& digest) {
  return BytesToHex(ByteVector(digest.begin(), digest.end()));
}

// FIPS 180-4's examples (NIST CSRC): the empty message, "abc" and the two-block 448-bit message.
TEST(Sha256Test, NistExamples) {
  EXPECT_EQ(Hex(Sha256::Hash({})), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  EXPECT_EQ(Hex(Sha256::Hash(Bytes("abc"))), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  EXPECT_EQ(Hex(Sha256::Hash(Bytes("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"))),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
}

// The digests are libsodium's crypto_hash_sha256 for every size around the block, fed whole or in pieces; Final()
// starts the hasher afresh, and a copy forks the midstate.
TEST(Sha256Test, DigestsAreLibsodiumsWholeOrInPieces) {
  EnsureSodiumInit();
  for (size_t size : {0u, 1u, 55u, 56u, 63u, 64u, 65u, 119u, 120u, 1000u, 1048576u + 1u}) {
    ByteVector data(size);
    for (size_t k = 0; k < size; ++k) {
      data[k] = static_cast<uint8_t>(k % 251);
    }
    Sha256::Digest expected{};
    crypto_hash_sha256(expected.data(), data.data(), data.size());
    EXPECT_EQ(Sha256::Hash(data), expected) << size;

    Sha256 pieces;
    const size_t cut = size / 3;
    pieces.Update(std::span(data).first(cut)).Update({}).Update(std::span(data).subspan(cut));
    EXPECT_EQ(pieces.Final(), expected) << size;
    EXPECT_EQ(pieces.Update(data).Final(), expected) << "afresh after Final, " << size;
  }

  Sha256 prefix;
  prefix.Update(Bytes("pre"));
  Sha256 fork = prefix;
  EXPECT_EQ(prefix.Update(Bytes("fix")).Final(), Sha256::Hash(Bytes("prefix")));
  EXPECT_EQ(fork.Update(Bytes("fab")).Final(), Sha256::Hash(Bytes("prefab")));
}

} // namespace
} // namespace pp::crypto
