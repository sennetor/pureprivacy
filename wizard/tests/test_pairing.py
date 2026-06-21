"""Tests for the pairing module (v0.2: address/tls/keys, with v1 back-compat)."""
from __future__ import annotations

import base64
import json
import tempfile
import time
import unittest
from pathlib import Path

from wizard import pairing


ONION_SELF = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx234567a.onion"
ONION_PEER = "zyxwvutsrqponmlkjihgfedcba765432zyxwvutsrqponmlkjihgfedcba765432.onion"
CLEARNET_PEER = "matrix.example.com"
SAMPLE_BUNDLE = {"x25519_pub": "AAAA", "ml_kem_ek": "BBBB", "suites": ["PP1-X"]}


class CodeGeneration(unittest.TestCase):
    def test_generate_onion_includes_required_fields(self) -> None:
        code = pairing.generate_code(ONION_SELF)
        self.assertEqual(code["version"], pairing.PAIR_VERSION)
        self.assertEqual(code["address"], ONION_SELF)
        self.assertEqual(code["tls"], "onion")
        self.assertGreater(code["expires_at"], int(time.time()))
        self.assertGreaterEqual(len(code["nonce"]), 16)
        self.assertNotIn("keys", code)

    def test_generate_clearnet_infers_tls(self) -> None:
        code = pairing.generate_code(CLEARNET_PEER)
        self.assertEqual(code["tls"], "clearnet")

    def test_generate_rejects_onion_tls_for_clearnet_address(self) -> None:
        with self.assertRaises(ValueError):
            pairing.generate_code(CLEARNET_PEER, tls="onion")

    def test_generate_rejects_clearnet_tls_for_onion(self) -> None:
        with self.assertRaises(ValueError):
            pairing.generate_code(ONION_SELF, tls="clearnet")

    def test_generate_rejects_bare_hostname_clearnet(self) -> None:
        with self.assertRaises(ValueError):
            pairing.generate_code("localhost")  # no dot

    def test_generate_carries_public_bundle(self) -> None:
        code = pairing.generate_code(ONION_SELF, public_bundle=SAMPLE_BUNDLE)
        self.assertEqual(code["keys"], SAMPLE_BUNDLE)


class EncodeDecode(unittest.TestCase):
    def test_round_trip(self) -> None:
        code = pairing.generate_code(ONION_SELF, public_bundle=SAMPLE_BUNDLE)
        self.assertEqual(pairing.decode_code(pairing.encode_code(code)), code)

    def test_clearnet_round_trip(self) -> None:
        code = pairing.generate_code(CLEARNET_PEER)
        self.assertEqual(pairing.decode_code(pairing.encode_code(code)), code)

    def test_decode_v1_back_compat(self) -> None:
        # A v0.1 box emits {version:1, onion, expires_at, nonce}.
        legacy = {
            "version": 1,
            "onion": ONION_PEER,
            "expires_at": int(time.time()) + 60,
            "nonce": "0" * 32,
        }
        decoded = pairing.decode_code(pairing.encode_code(legacy))
        self.assertEqual(decoded, legacy)
        self.assertEqual(pairing.code_address(decoded), ONION_PEER)

    def test_decode_bad_base64(self) -> None:
        with self.assertRaises(ValueError):
            pairing.decode_code("!!!not-base64!!!")

    def test_decode_bad_json(self) -> None:
        bad = base64.urlsafe_b64encode(b"not-json").decode()
        with self.assertRaises(ValueError):
            pairing.decode_code(bad)

    def test_decode_wrong_version(self) -> None:
        code = pairing.generate_code(ONION_SELF)
        code["version"] = 999
        with self.assertRaises(ValueError) as ctx:
            pairing.decode_code(pairing.encode_code(code))
        self.assertIn("version", str(ctx.exception))

    def test_decode_expired(self) -> None:
        code = pairing.generate_code(ONION_SELF)
        code["expires_at"] = int(time.time()) - 60
        with self.assertRaises(ValueError) as ctx:
            pairing.decode_code(pairing.encode_code(code))
        self.assertIn("expired", str(ctx.exception))

    def test_decode_missing_nonce(self) -> None:
        code = pairing.generate_code(ONION_SELF)
        code["nonce"] = ""
        with self.assertRaises(ValueError):
            pairing.decode_code(pairing.encode_code(code))

    def test_decode_v1_non_onion_rejected(self) -> None:
        legacy = {
            "version": 1,
            "onion": "matrix.example.com",
            "expires_at": int(time.time()) + 60,
            "nonce": "0" * 32,
        }
        with self.assertRaises(ValueError):
            pairing.decode_code(pairing.encode_code(legacy))

    def test_decode_bad_keys_rejected(self) -> None:
        code = pairing.generate_code(ONION_SELF)
        code["keys"] = "not-an-object"
        with self.assertRaises(ValueError):
            pairing.decode_code(pairing.encode_code(code))


class StoreRoundTrip(unittest.TestCase):
    def test_save_and_load(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            shared = Path(d)
            self.assertEqual(pairing.load_pairings(shared), [])
            code = pairing.generate_code(ONION_PEER, public_bundle=SAMPLE_BUNDLE)
            new = pairing.save_pairing(shared, code)
            self.assertEqual(new.address, ONION_PEER)
            self.assertEqual(new.keys, SAMPLE_BUNDLE)
            peers = pairing.load_pairings(shared)
            self.assertEqual([p.address for p in peers], [ONION_PEER])
            self.assertEqual(peers[0].onion, ONION_PEER)  # back-compat alias

    def test_clearnet_peer_persisted(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            shared = Path(d)
            pairing.save_pairing(shared, pairing.generate_code(CLEARNET_PEER))
            peers = pairing.load_pairings(shared)
            self.assertEqual(peers[0].tls, "clearnet")

    def test_pairings_json_keeps_legacy_onion_key(self) -> None:
        # Downgrade safety: an old render_config reads `onion`.
        with tempfile.TemporaryDirectory() as d:
            shared = Path(d)
            pairing.save_pairing(shared, pairing.generate_code(ONION_PEER))
            raw = json.loads((shared / "pairings.json").read_text())
            self.assertEqual(raw["peers"][0]["onion"], ONION_PEER)
            self.assertEqual(raw["peers"][0]["address"], ONION_PEER)

    def test_load_legacy_pairings_json(self) -> None:
        # A pairings.json written by v0.1 (only `onion`).
        with tempfile.TemporaryDirectory() as d:
            shared = Path(d)
            (shared / "pairings.json").write_text(
                json.dumps({"peers": [{"onion": ONION_PEER, "added_at": 1, "nonce": "n"}]})
            )
            peers = pairing.load_pairings(shared)
            self.assertEqual(peers[0].address, ONION_PEER)
            self.assertEqual(peers[0].tls, "onion")

    def test_replay_protection(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            shared = Path(d)
            code = pairing.generate_code(ONION_PEER)
            pairing.save_pairing(shared, code)
            with self.assertRaises(ValueError):
                pairing.save_pairing(shared, code)

    def test_re_pair_with_fresh_nonce(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            shared = Path(d)
            pairing.save_pairing(shared, pairing.generate_code(ONION_PEER))
            time.sleep(0.001)
            pairing.save_pairing(shared, pairing.generate_code(ONION_PEER))
            self.assertEqual(len(pairing.load_pairings(shared)), 1)

    def test_remove(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            shared = Path(d)
            pairing.save_pairing(shared, pairing.generate_code(ONION_PEER))
            self.assertTrue(pairing.remove_pairing(shared, ONION_PEER))
            self.assertEqual(pairing.load_pairings(shared), [])
            self.assertFalse(pairing.remove_pairing(shared, ONION_PEER))

    def test_load_handles_corrupt_json(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            shared = Path(d)
            (shared / "pairings.json").write_text("{not json")
            self.assertEqual(pairing.load_pairings(shared), [])


if __name__ == "__main__":
    unittest.main()
