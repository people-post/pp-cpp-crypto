# Secret bytes: SecretBytes and SecretArray<N>

Secret bytes (a data key, a seed, a private key, a KDF result, a session secret) have been held as a `ByteVector` or a
`std::array<uint8_t, N>`. Each holder wiped them by hand, and a wipe that is missed shows nothing. A byte vector also
logs, copies and compares like any other.

`crypto/Secret.h` has two types that hold such bytes instead, and the wipe functions they use. They are in this
library so that every library that holds key bytes can use them, and so that this library's own functions can take
and return them.

## The types

- **`SecretBytes`**: any length, on the heap. Its storage is a pointer and a size, not a `std::vector`, so no bytes
  sit in spare capacity that a wipe over the size does not reach. Its length is set when it is made: there is no
  `push_back` or `resize`.
- **`SecretArray<N>`**: N bytes held inside the object, for the 32-byte keys that are most of the cases. It needs no
  heap and has nothing to free.

### No unset secret

Neither type has a default constructor. An all-zero `SecretArray<32>` looks like a key, and anyone knows it. That is
the state a caller reaches when a derivation is refused (`HkdfSha256` zeroes its output and returns false) and the
caller drops the bool. So a value is made only by a call that fills it and says whether that worked:

- **`Filled(fill)`** (`SecretBytes::Filled(size, fill)`): `fill` gets a zeroed span of exactly the size and returns
  `bool`; a byte it leaves is zero, never what the heap held before.
  On true the result holds the bytes. On false the bytes are wiped and the result is `std::nullopt`, so a refused
  KDF never becomes a key. The span exists only inside `fill`: there is no writable accessor.

  ```cpp
  auto key = SecretArray<32>::Filled([&](std::span<uint8_t> out) { return HkdfSha256(salt, ikm, info, out); });
  if (!key) { /* refused: no key exists */ }
  ```

- **`Random()`** (`SecretBytes::Random(size)`): bytes from the system's random source.
- **`CopyOf(span)`**: a copy in, named so that it is as findable as `Copy()`. For `SecretArray<N>`, a span of another
  length gives `std::nullopt`. The source stays the caller's to wipe.
- **`SecretBytes::Take(ByteVector&&)`**: takes the bytes, then wipes the vector over its whole capacity. Copies that
  the vector's earlier growth left on the heap are out of reach: build secret bytes with `Filled` instead of growing a
  vector.

A value that has been moved from is unset, not zero: `IsSet()` is false and `View()` is empty, so a function that needs
N bytes refuses it. An empty `SecretBytes` (from `Random(0)`, an empty `CopyOf` or `Take`) is unset in the same way,
and `Filled(0, …)` gives `std::nullopt`.

### Rules for both

| | |
| --- | --- |
| **Wiped** | at destruction, at assignment (the old bytes go before the new ones take their place), and when moved from. A wipe covers all the storage, not only the bytes in use. |
| **Copies** | no copy constructor or copy assignment. `Copy()` is the one way to another value, and `CopyOf()` the one way in from plain bytes. |
| **Into text** | no `operator<<`, no formatter, no conversion to a string, a `ByteVector` or a span. A logger that is handed one does not compile. |
| **Reading** | `View()` gives a `std::span<const uint8_t>`, for the code that uses the secret (a cipher, a KDF, a seal). `rg 'View\(\)'` lists every such place. |
| **Equality** | constant time over equal lengths. Different lengths compare unequal at once, since the length is not secret. An unset `SecretArray` equals another unset one and no set one. |

What neither does:

- No locked memory (`sodium_malloc`, `mlock`). Locking takes a page per value and fails under some limits. The threat
  this answers is bytes left behind, not paging.
- No implicit conversion out. Moving a holder to these types is a compile-time change, so every place it touches
  shows up in a diff.
- No reach into other libraries' stack frames. A function that hands a key to BoringSSL or libsodium leaves what
  those keep on their own stacks. `HkdfSha256` says so for HMAC's padded key.

### The wipe functions

- `WipeBytes(span)`: zeroes with stores the compiler keeps (`sodium_memzero`).
- `WipeWhole(ByteVector&)` and `WipeWhole(std::string&)`: zero all the storage, up to the capacity, then empty the
  value. A short `std::string` keeps its text inside the object, and a move leaves those bytes there with a size of
  zero: a wipe over the size alone misses them.

## Order of work

1. This note and the two types.
2. **This library's own holders**, with no change for anyone pinning it. The old signatures stay. Each step is a minor
   release.
   - A call that only takes key bytes gets an overload that takes `View()`: `MlDsa::Sign(span, span)`. The
     AEAD's `SealInto` and `OpenInto` take the key as a span already.
   - A call that gives key bytes back gets a new call named for it, ending in `Secret`, whose result is filled through
     `Filled`: `MlKem::GenerateSecretKeyPair`, `EncapsulateSecret`, `DecapsulateSecret`. No call's result type
     changes with the form of its arguments, so moving a key to `SecretBytes` cannot turn an old call into another
     without its name changing too.
3. **Libraries above**, one at a time and each at its own pin. A public field or call that carries key bytes gets a
   new member or call beside the old one. The old one is deprecated by doc comment and removed at that library's
   next major.

## Tests

- `secret_test.cpp`:
  - Each way in, and that a refused `Filled` (including a refused `HkdfSha256`) gives no value.
  - A moved-from value is unset, and unset is not the all-zero key.
  - A `SecretArray`'s own storage, built in place, holds no byte of the secret after a move, a move-assign or its
    destruction.
  - Compile-time checks: no default constructor, no copy, no streaming, and no conversion to a string, a
    `ByteVector` or a span.
- `secret_wipe_test.cpp`: this binary's `operator delete` scans each block before it is freed. No freed block may
  hold the secret after a `SecretBytes` is destroyed, assigned over, moved from or refused, or after `Take` and
  `WipeWhole` reach past a vector's size. It runs on Linux without a sanitizer, so CI's Linux `build` leg must stay
  free of sanitizers.
