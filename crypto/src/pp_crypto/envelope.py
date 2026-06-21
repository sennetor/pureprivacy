"""Hybrid post-quantum message envelope.

`seal()` encrypts an opaque payload to a peer's `PublicBundle`; `open()`
reverses it with the holder's `HybridIdentity`.  The envelope is a small JSON
object whose ciphertext can ride inside an ordinary Matrix message body —
i.e. it sits *inside* Megolm, double-encrypting content so it survives even a
future quantum break of Matrix's classical Olm/Megolm.

The key schedule is a standard hybrid KEM combiner:

    ss_classical = X25519(eph_priv, peer_x25519_pub)
    ss_pq, kem_ct = ML-KEM-768.encaps(peer_ml_kem_ek)
    key = HKDF-SHA256(ss_classical || ss_pq, info = transcript)
    ciphertext = AES-256-GCM(key, nonce, plaintext, aad = suite_id)

Both shared secrets feed the KDF, and the transcript (suite id, ephemeral
public key, KEM ciphertext) is bound into the HKDF `info`, so tampering with
either KEM input — or with the suite label — changes the derived key and the
AEAD tag fails closed.  Breaking one KEM alone yields only half the input and
still cannot recover the key.

This is a proof-of-concept hybrid *handshake-per-message* (like Signal's
PQXDH initial agreement), not yet a post-quantum ratchet — see the rebuild
plan for what is deliberately deferred.
"""
from __future__ import annotations

import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from kyber_py.ml_kem import ML_KEM_768

from . import ciphersuite
from .identity import HybridIdentity, PublicBundle

ENVELOPE_VERSION = 1


class EnvelopeError(Exception):
    """Sealing or opening an envelope failed (bad suite, tamper, malformed)."""


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def _transcript(suite_id: str, eph_pub: bytes, kem_ct: bytes) -> bytes:
    """Bind everything that produced the key into the HKDF info string."""
    return b"PP-ENVELOPE|" + suite_id.encode("ascii") + b"|" + eph_pub + b"|" + kem_ct


def _derive_key(ss_classical: bytes, ss_pq: bytes, info: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info,
    ).derive(ss_classical + ss_pq)


def seal(plaintext: bytes, recipient: PublicBundle, *, suite_id: str | None = None) -> dict:
    """Seal `plaintext` to `recipient`. Returns a JSON-serialisable envelope.

    If `suite_id` is None, negotiate the strongest suite we and the recipient
    both support.
    """
    if suite_id is None:
        suite_id = ciphersuite.negotiate(
            ciphersuite.supported_suite_ids(), recipient.suites
        )
    elif not ciphersuite.is_supported(suite_id):
        raise EnvelopeError(f"unsupported suite: {suite_id}")

    # Only PP1 is implemented; the suite object is the dispatch point for
    # future suites (different KEM/AEAD branches hang off suite.* here).
    ciphersuite.get_suite(suite_id)

    try:
        eph = X25519PrivateKey.generate()
        eph_pub = eph.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        peer_x = X25519PublicKey.from_public_bytes(recipient.x25519_pub)
        ss_classical = eph.exchange(peer_x)

        ss_pq, kem_ct = ML_KEM_768.encaps(recipient.ml_kem_ek)

        info = _transcript(suite_id, eph_pub, kem_ct)
        key = _derive_key(ss_classical, ss_pq, info)

        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, plaintext, suite_id.encode("ascii"))
    except EnvelopeError:
        raise
    except Exception as exc:  # malformed recipient key material, etc.
        raise EnvelopeError(f"seal failed: {exc}") from exc

    return {
        "v": ENVELOPE_VERSION,
        "suite": suite_id,
        "epk": _b64(eph_pub),
        "kem": _b64(kem_ct),
        "n": _b64(nonce),
        "ct": _b64(ct),
    }


def open(envelope: dict, identity: HybridIdentity) -> bytes:
    """Open an envelope sealed to `identity`. Raises EnvelopeError on tamper."""
    try:
        if envelope.get("v") != ENVELOPE_VERSION:
            raise EnvelopeError(f"unsupported envelope version: {envelope.get('v')}")
        suite_id = envelope["suite"]
        if not ciphersuite.is_supported(suite_id):
            raise EnvelopeError(f"unsupported suite: {suite_id}")

        eph_pub = _unb64(envelope["epk"])
        kem_ct = _unb64(envelope["kem"])
        nonce = _unb64(envelope["n"])
        ct = _unb64(envelope["ct"])
    except EnvelopeError:
        raise
    except (KeyError, ValueError, TypeError) as exc:
        raise EnvelopeError(f"malformed envelope: {exc}") from exc

    try:
        x_priv = X25519PrivateKey.from_private_bytes(identity.x25519_priv)
        ss_classical = x_priv.exchange(X25519PublicKey.from_public_bytes(eph_pub))
        ss_pq = ML_KEM_768.decaps(identity.ml_kem_dk, kem_ct)

        info = _transcript(suite_id, eph_pub, kem_ct)
        key = _derive_key(ss_classical, ss_pq, info)

        return AESGCM(key).decrypt(nonce, ct, suite_id.encode("ascii"))
    except InvalidTag as exc:
        # Wrong key (tampered KEM input, wrong recipient) or corrupted ct/tag.
        raise EnvelopeError("authentication failed: envelope tampered or not for us") from exc
    except Exception as exc:
        raise EnvelopeError(f"open failed: {exc}") from exc
