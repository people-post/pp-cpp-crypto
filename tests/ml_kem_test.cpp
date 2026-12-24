#include "crypto/MlKem.h"
#include "crypto/Secret.h"

#include <gtest/gtest.h>

#include <algorithm>

namespace pp::crypto {
namespace {

TEST(MlKemTest, RoundTripEncapsulation) {
  auto alice = MlKem::GenerateKeyPair();
  auto bob = MlKem::GenerateKeyPair();
  ASSERT_TRUE(static_cast<bool>(alice));
  ASSERT_TRUE(static_cast<bool>(bob));

  auto encap = MlKem::Encapsulate(bob->public_key);
  ASSERT_TRUE(static_cast<bool>(encap));
  EXPECT_EQ(encap->shared_secret.size(), kMlKem768SharedSecretBytes);
  EXPECT_EQ(encap->ciphertext.size(), kMlKem768CiphertextBytes);

  auto decap = MlKem::Decapsulate(bob->private_key, encap->ciphertext);
  ASSERT_TRUE(static_cast<bool>(decap));
  EXPECT_EQ(*decap, encap->shared_secret);
}

TEST(MlKemTest, SeededKeygenIsDeterministic) {
  ByteVector coins(kMlKem768KeygenCoinsBytes, 0x11);
  auto a = MlKem::GenerateKeyPairFromSeed(coins);
  auto b = MlKem::GenerateKeyPairFromSeed(coins);
  ASSERT_TRUE(static_cast<bool>(a));
  ASSERT_TRUE(static_cast<bool>(b));
  EXPECT_EQ(a->public_key, b->public_key);
  EXPECT_EQ(a->private_key, b->private_key);

  auto encap = MlKem::Encapsulate(a->public_key);
  ASSERT_TRUE(static_cast<bool>(encap));
  auto decap = MlKem::Decapsulate(a->private_key, encap->ciphertext);
  ASSERT_TRUE(static_cast<bool>(decap));
  EXPECT_EQ(*decap, encap->shared_secret);

  EXPECT_FALSE(static_cast<bool>(MlKem::GenerateKeyPairFromSeed(ByteVector(32, 1))));
}

// The secret-holding calls (docs/SECRETS.md) give the same bytes as the plain ones, both ways round.
TEST(MlKemTest, SecretCallsMatchThePlainOnes) {
  auto keys = MlKem::GenerateSecretKeyPair();
  ASSERT_TRUE(static_cast<bool>(keys));
  EXPECT_EQ(keys->public_key.size(), kMlKem768PublicKeyBytes);
  EXPECT_EQ(keys->private_key.size(), kMlKem768PrivateKeyBytes);

  auto encap = MlKem::EncapsulateSecret(keys->public_key);
  ASSERT_TRUE(static_cast<bool>(encap));
  EXPECT_EQ(encap->ciphertext.size(), kMlKem768CiphertextBytes);
  auto decap = MlKem::DecapsulateSecret(keys->private_key.View(), encap->ciphertext);
  ASSERT_TRUE(static_cast<bool>(decap));
  EXPECT_TRUE(*decap == encap->shared_secret);

  ByteVector private_copy(keys->private_key.View().begin(), keys->private_key.View().end());
  auto plain = MlKem::Decapsulate(private_copy, encap->ciphertext);
  WipeWhole(private_copy);
  ASSERT_TRUE(static_cast<bool>(plain));
  EXPECT_TRUE(
      std::equal(plain->begin(), plain->end(), encap->shared_secret.View().begin(), encap->shared_secret.View().end()));

  auto plain_encap = MlKem::Encapsulate(keys->public_key);
  ASSERT_TRUE(static_cast<bool>(plain_encap));
  auto from_plain = MlKem::DecapsulateSecret(keys->private_key.View(), plain_encap->ciphertext);
  ASSERT_TRUE(static_cast<bool>(from_plain));
  EXPECT_TRUE(std::equal(plain_encap->shared_secret.begin(), plain_encap->shared_secret.end(),
                         from_plain->View().begin(), from_plain->View().end()));
}

TEST(MlKemTest, SecretCallsRefuseWrongSizesAndAnUnsetKey) {
  auto keys = MlKem::GenerateSecretKeyPair();
  ASSERT_TRUE(static_cast<bool>(keys));
  auto encap = MlKem::EncapsulateSecret(keys->public_key);
  ASSERT_TRUE(static_cast<bool>(encap));

  EXPECT_FALSE(static_cast<bool>(MlKem::EncapsulateSecret(ByteVector(kMlKem768PublicKeyBytes - 1, 1))));
  EXPECT_FALSE(static_cast<bool>(MlKem::DecapsulateSecret(keys->private_key.View(), ByteVector(10, 1))));
  EXPECT_FALSE(static_cast<bool>(
      MlKem::DecapsulateSecret(keys->private_key.View().first(kMlKem768PrivateKeyBytes - 1), encap->ciphertext)));

  SecretBytes moved = std::move(keys->private_key);
  EXPECT_FALSE(static_cast<bool>(MlKem::DecapsulateSecret(keys->private_key.View(), encap->ciphertext)))
      << "a moved-from key is unset, and refused";
  EXPECT_TRUE(static_cast<bool>(MlKem::DecapsulateSecret(moved.View(), encap->ciphertext)));
}

} // namespace
} // namespace pp::crypto
