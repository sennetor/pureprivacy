"""Ciphersuite negotiation + identity serialisation tests."""
from __future__ import annotations

import unittest

from pp_crypto import HybridIdentity, PublicBundle, ciphersuite
from pp_crypto.ciphersuite import NoCommonSuite


class Negotiation(unittest.TestCase):
    def test_picks_highest_priority_mutual(self) -> None:
        weak = "PP0-WEAK"
        strong = ciphersuite.DEFAULT_SUITE_ID
        # Only DEFAULT is in the registry, so an unknown weak suite is ignored
        # even when both advertise it.
        chosen = ciphersuite.negotiate([strong, weak], [weak, strong])
        self.assertEqual(chosen, strong)

    def test_ignores_unknown_suites(self) -> None:
        with self.assertRaises(NoCommonSuite):
            ciphersuite.negotiate(["PP0-WEAK"], ["PP0-WEAK"])

    def test_no_overlap_raises(self) -> None:
        with self.assertRaises(NoCommonSuite):
            ciphersuite.negotiate(ciphersuite.supported_suite_ids(), [])

    def test_downgrade_resistance(self) -> None:
        # A peer reordering its advertisement cannot force a weaker choice:
        # we rank by our own registry priority, not the peer's order.
        chosen = ciphersuite.negotiate(
            ciphersuite.supported_suite_ids(),
            list(reversed(ciphersuite.supported_suite_ids())),
        )
        self.assertEqual(chosen, ciphersuite.supported_suite_ids()[0])


class IdentitySerialisation(unittest.TestCase):
    def test_public_bundle_round_trip(self) -> None:
        ident = HybridIdentity.generate()
        bundle = ident.bundle()
        again = PublicBundle.from_dict(bundle.to_dict())
        self.assertEqual(again.x25519_pub, bundle.x25519_pub)
        self.assertEqual(again.ml_kem_ek, bundle.ml_kem_ek)
        self.assertEqual(again.suites, bundle.suites)

    def test_private_identity_round_trip(self) -> None:
        ident = HybridIdentity.generate()
        again = HybridIdentity.from_dict(ident.to_dict())
        self.assertEqual(again.x25519_priv, ident.x25519_priv)
        self.assertEqual(again.ml_kem_dk, ident.ml_kem_dk)

    def test_save_load_and_perms(self) -> None:
        import os
        import stat
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "identity.json"
            ident = HybridIdentity.generate()
            ident.save(p)
            loaded = HybridIdentity.load(p)
            self.assertEqual(loaded.x25519_priv, ident.x25519_priv)
            mode = stat.S_IMODE(os.stat(p).st_mode)
            self.assertEqual(mode, 0o600)

    def test_bundle_advertises_supported_suites(self) -> None:
        ident = HybridIdentity.generate()
        self.assertEqual(ident.bundle().suites, ciphersuite.supported_suite_ids())


if __name__ == "__main__":
    unittest.main()
