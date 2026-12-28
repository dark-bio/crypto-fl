# Changelog

## 0.21.10

- Wrap darkbio-crypto v0.21.10
- Build the native libraries with updated Rust dependencies, including cipher 0.5.3, thiserror 2.0.24 and tokio 1.55.0
- Raise the cbor minimum to 6.5.7
- Update to Flutter 3.50.4

## 0.21.9

- Build the native libraries with block-buffer 0.12.3

## 0.21.8

- Build the native libraries with keccak 0.2.4 and cc 1.15.0
- Raise the cbor minimum to 6.5.6

## 0.21.7

- Wrap darkbio-crypto v0.21.7
- Raise the cbor minimum to 6.5.5
- Require Dart 3.13 (shipped in Flutter 3.47), since cbor 6.5.5 needs it

## 0.21.6

- Build with updated Rust dependencies, including ml-dsa 0.1.3, ml-kem 0.3.8 and hpke 0.15.3
- Require Rust 1.89 to build the plugin from source, since ml-kem 0.3.8 and keccak 0.2.3 need it
- Update to Flutter 3.50.3 and build the Android example with Gradle 9.9.4

## 0.21.5

- Wrap darkbio-crypto v0.21.5
- Build with serde 1.0.228 and pin-project-lite 0.2.19, replacing yanked releases
- Target Java 17 in the Android build and drop the Kotlin Gradle plugin so apps on Android Gradle plugin 9 can use built-in Kotlin
- Fix Android source builds by removing the unsupported `buildMode` setting from the cargokit block
- Update to Flutter 3.50.2, moving the example app to iOS 15 while keeping the plugin on iOS 13
- Build the Android example with Gradle 9.9.3, Android Gradle plugin 9.5.3 and Kotlin 2.5.0

## 0.21.4

- Wrap darkbio-crypto v0.21.4
- Link the overview diagram in the README with absolute URLs, so pub.dev shows it

## 0.21.3

- Wrap darkbio-crypto v0.21.3
- Build with curve25519-dalek 5.1.0, which fixes RUSTSEC-2026-0620

## 0.21.2

- Add light and dark variants of the overview diagram with automatic theme switching in the README

## 0.21.0

- Wrap darkbio-crypto v0.21.0, with RSA 0.10 and hedged xDSA signatures
- Add `cwt.issueAt` to set the COSE signature timestamp when issuing a token
- Reject Dart map keys that encode as the same CBOR key, including inside iterables
- Reject blank lines in the base64 body of PEM keys
- Compare xDSA, xHPKE and RSA public keys by value
- Clear native buffers used to import secret keys, derive keys, and seal or decrypt plaintext

## 0.20.1

- Wrap darkbio-crypto v0.20.1
- Build with ctutils 0.4.6 and tokio 1.54.1, which fix RUSTSEC-2026-0385 and RUSTSEC-2026-0386

## 0.20.0

- Wrap darkbio-crypto v0.20.0
- Require `Padding.none()` or `Padding.buckets(floor: ..., step: ...)` in COSE `seal`, `sealAt` and `encrypt`
- Strip encrypted zero padding when opening, and reject nonzero padding bytes
- Reject bucket parameters outside 1 to 2^32 - 1 with an `ArgumentError`

## 0.19.4

- Add `signAt`, `signDetachedAt`, `verifyAt`, `verifyDetachedAt`, `sealAt` and `openAt`, which take the signature time from the caller instead of the system clock

## 0.19.3

- Wrap darkbio-crypto v0.19.3, whose COSE `signer` and `peek` wipe the payload copy they make

## 0.19.2

- Mark the test vectors as false secrets, so pub.dev accepts the package

## 0.19.1

- Wrap darkbio-crypto v0.19.1
- Document every public API, with an example per library
- Sort CWT claim keys, so claims can be set in any order
- Compare key fingerprints by their bytes
- Check COSE payloads and CWT claims against the CBOR subset when reading them
- Encode CBOR lists and maps of any size with a definite length
- Decode CWT claims into the types they are set with, so they issue again unchanged
- Reject a negative COSE drift and out-of-range `argon2`, `hkdf` and `rand` integers
- Reject text holding a lone surrogate, instead of encoding it as U+FFFD
- Add `dispose()` to secret keys and HPKE contexts, wiping them from memory on demand
- Name the native library correctly in the macOS, Linux and Windows source builds
- Add a Dart test suite with the shared test vectors, run in CI
- Refresh dependency locks

## 0.18.0

- Wrap darkbio-crypto v0.18.0
- Refresh dependency locks

## 0.17.2

- Wrap darkbio-crypto v0.17.2
- Refresh dependency locks and workflow actions

## 0.17.1

- Wrap darkbio-crypto v0.17.1

## 0.17.0

- Wrap darkbio-crypto v0.17.0
- Bump flutter_rust_bridge to 2.13.0
- Refresh vendored cargokit (Android 16KB page size support)

## 0.16.0

- Wrap darkbio-crypto v0.16.0
- Remove X.509 certificate APIs (xDSA/xHPKE `fromCertDer`/`fromCertPem`/`toCertDer`/`toCertPem`)

## 0.15.0

- Wrap darkbio-crypto v0.15.0

## 0.13.1

- Fix CWT verification issue due to CBOR package bug

## 0.13.0

- Wrap darkbio-crypto v0.13.0
- Add xHPKE Sender/Receiver multi-message encryption contexts
- Add CWT (CBOR Web Token) support with typed CWT and EAT claims

## 0.11.11

- Wrap darkbio-crypto v0.11.11
- Bring version number into sync with ecosystem

## 0.3.2

- Fix build script that was referencing old podfile

## 0.3.1

- Wrap darkbio-crypto v0.11.9

## 0.3.0

- Expose CBOR verification, enforce it through COSE
- Wrap darkbio-crypto v0.11.7

## 0.2.1

- Fix iOS symbol stripping in published package
- Wrap darkbio-crypto v0.11.6

## 0.2.0

- Patch binary symbol table on iOS/macOS for parallel loading
- Wrap darkbio-crypto v0.11.5 to fix an upstream version issue

## 0.1.4

- Remove stale duplicate FRB generated code

## 0.1.3

- Fix iOS bundle to load statically

## 0.1.2

- Create whole outer wrapper for cleaner docs

## 0.1.1

- Version bump for pub.dev publishing

## 0.1.0

- Test release wrapping the darkbio-crypto v0.11.4 Rust crate
