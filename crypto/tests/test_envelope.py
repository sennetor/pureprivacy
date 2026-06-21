"""Envelope round-trip, tamper, and hybrid-binding tests."""
from __future__ import annotations

import copy
import unittest

from pp_crypto import EnvelopeError, HybridIdentity, open as open_env, seal
from pp_crypto.envelope import _derive_key, _transcript


class RoundTrip(unittest.TestCase):
    def setUp(self) -> None:
        self.alice = HybridIdentity.generate()
        self.bob = HybridIdentity.generate()

    def test_seal_open_round_trip(self) -> None:
        msg = b"meet at the usual place, 0300"
        env = seal(msg, self.bob.bundle())
        self.assertEqual(open_env(env, self.bob), msg)

    def test_unicode_payload(self) -> None:
        msg = "post-quantum ✓ — Ω".encode("utf-8")
        env = seal(msg, self.bob.bundle())
        self.assertEqual(open_env(env, self.bob), msg)

    def test_each_seal_is_fresh(self) -> None:
        # Ephemeral key + ML-KEM randomness => different ciphertext each time.
        a = seal(b"x", self.bob.bundle())
        b = seal(b"x", self.bob.bundle())
        self.assertNotEqual(a["ct"], b["ct"])
        self.assertNotEqual(a["epk"], b["epk"])

    def test_wrong_recipient_cannot_open(self) -> None:
        env = seal(b"for bob only", self.bob.bundle())
        with self.assertRaises(EnvelopeError):
            open_env(env, self.alice)


class Tamper(unittest.TestCase):
    def setUp(self) -> None:
        self.bob = HybridIdentity.generate()
        self.env = seal(b"authentic", self.bob.bundle())

    def _flip(self, field: str) -> dict:
        e = copy.deepcopy(self.env)
        raw = bytearray(__import__("base64").b64decode(e[field]))
        raw[0] ^= 0x01
        e[field] = __import__("base64").b64encode(bytes(raw)).decode()
        return e

    def test_tampered_ciphertext_rejected(self) -> None:
        with self.assertRaises(EnvelopeError):
            open_env(self._flip("ct"), self.bob)

    def test_tampered_nonce_rejected(self) -> None:
        with self.assertRaises(EnvelopeError):
            open_env(self._flip("n"), self.bob)

    def test_tampered_classical_pubkey_rejected(self) -> None:
        # Corrupting the ephemeral X25519 key changes ss_classical => key fails.
        with self.assertRaises(EnvelopeError):
            open_env(self._flip("epk"), self.bob)

    def test_tampered_pq_ciphertext_rejected(self) -> None:
        # Corrupting the ML-KEM ciphertext changes ss_pq => key fails.
        with self.assertRaises(EnvelopeError):
            open_env(self._flip("kem"), self.bob)

    def test_suite_downgrade_label_rejected(self) -> None:
        e = copy.deepcopy(self.env)
        e["suite"] = "PP9-UNKNOWN"
        with self.assertRaises(EnvelopeError):
            open_env(e, self.bob)


class HybridBinding(unittest.TestCase):
    """Both shared secrets must contribute to the derived key."""

    def test_both_kems_bind_the_key(self) -> None:
        info = _transcript("PP1", b"epk", b"kem")
        base = _derive_key(b"A" * 32, b"B" * 32, info)
        only_classical_changed = _derive_key(b"C" * 32, b"B" * 32, info)
        only_pq_changed = _derive_key(b"A" * 32, b"D" * 32, info)
        # Changing either half alone changes the key — neither is ignored.
        self.assertNotEqual(base, only_classical_changed)
        self.assertNotEqual(base, only_pq_changed)


if __name__ == "__main__":
    unittest.main()
