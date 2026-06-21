# PurePrivacy Android client (v0.2 scaffold)

This is a **scaffold**, deliberately not a finished app. It was built in an
environment with no Android toolchain or device, so the actual APK build and
on-device validation are **deferred** to a machine that has them. What's here:

| Module | What it is | Buildable / testable where |
|---|---|---|
| `:pqcrypto` | The hybrid post-quantum envelope in Kotlin — the portable, security-critical core. Wire-compatible with the server's Python `pp_crypto`. | **Any JDK** (`./gradlew :pqcrypto:test`) — no Android SDK or device needed |
| `:app` *(stub)* | The Matrix client UI that would embed `:pqcrypto`. Not implemented in this scaffold. | Needs Android SDK + Gradle + a device/emulator |

## Why this split

The valuable, hard-to-get-right part is the **crypto**, and it's pure JVM, so
it can be validated immediately on a laptop with just a JDK. The Matrix client
itself (login, sync, room UI) is a large, separate effort that genuinely needs
the Android toolchain and a device — so it's scoped out of this scaffold rather
than half-built and unvalidated.

## Validate the crypto (needs only a JDK ≥ 17)

```bash
cd android
./gradlew :pqcrypto:test
```

This runs `EnvelopeTest` — round-trip, tamper rejection, hybrid binding,
negotiation — mirroring the server's `crypto/tests/test_envelope.py`.

> The Gradle wrapper (`gradlew`, `gradle/wrapper/…`) is not committed here;
> generate it on a machine with Gradle via `gradle wrapper`, or run with a
> system Gradle ≥ 8.5.

## Cross-language interop (verify before shipping)

`:pqcrypto` and the server's `pp_crypto` are designed to be byte-compatible:
- **X25519** shared secret — RFC 7748, identical on both sides.
- **ML-KEM-768** — FIPS 203; the *encapsulation key* (1184 B) and *ciphertext*
  (1088 B) that cross the wire are standardised, so a ciphertext made by one
  side decapsulates on the other. (Private-key encodings never cross the wire,
  so impl differences there don't matter.)
- **HKDF-SHA256 / AES-256-GCM / transcript bytes / JSON field names** — all
  identical (see `Envelope.kt` vs `crypto/src/pp_crypto/envelope.py`).

**Action item for the toolchain machine:** add an interop test that seals an
envelope in Kotlin and opens it in Python (and vice versa) to confirm the
ML-KEM implementations (`kyber-py` ↔ BouncyCastle) agree end-to-end. This is
the one thing that can't be verified without running both stacks.

## Building the actual client (later)

1. Install Android Studio / the Android SDK + a JDK.
2. Add an `:app` module (uncomment in `settings.gradle.kts`).
3. Wire a Matrix client — recommended: the official
   [`matrix-rust-sdk`](https://github.com/matrix-org/matrix-rust-sdk) via its
   Kotlin bindings, or `matrix-android-sdk2`.
4. On send: wrap the message body with `Envelope.seal(...)` and post it as the
   `io.pureprivacy.pqc` content key inside `m.room.message` (matching
   `mcp-server/src/pureprivacy_mcp/pqc.py`). On receive: detect that key and
   `Envelope.open(...)`.
5. Get the peer's `PublicBundle` from the pairing QR (the server already
   carries it in pair-code v2 — see `wizard/src/wizard/pairing.py`).
6. Build + run on a device; validate against a live PurePrivacy box.
