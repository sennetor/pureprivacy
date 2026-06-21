"""Tests for the MCP post-quantum message layer (pqc.py).

These exercise the full bot-path round trip — seal -> Matrix content ->
detect -> open — between two independent hybrid identities, with no running
homeserver involved.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from pp_crypto import HybridIdentity
from pureprivacy_mcp import pqc


class MessageRoundTrip(unittest.TestCase):
    def setUp(self) -> None:
        self.bot = HybridIdentity.generate()  # recipient
        self.peer = HybridIdentity.generate()  # unrelated identity

    def test_build_and_open(self) -> None:
        content = pqc.build_message_content("rendezvous at 0300", self.bot.bundle())
        self.assertEqual(content["msgtype"], "m.text")
        self.assertEqual(content["body"], pqc.FALLBACK_BODY)
        self.assertTrue(pqc.is_enveloped(content))
        self.assertEqual(pqc.open_message_content(content, self.bot), "rendezvous at 0300")

    def test_unicode(self) -> None:
        content = pqc.build_message_content("post-quantum ✓ Ω", self.bot.bundle())
        self.assertEqual(pqc.open_message_content(content, self.bot), "post-quantum ✓ Ω")

    def test_wrong_recipient_cannot_open(self) -> None:
        content = pqc.build_message_content("for the bot", self.bot.bundle())
        with self.assertRaises(pqc.PQCMessageError):
            pqc.open_message_content(content, self.peer)

    def test_plain_message_not_enveloped(self) -> None:
        self.assertFalse(pqc.is_enveloped({"msgtype": "m.text", "body": "hi"}))
        self.assertFalse(pqc.is_enveloped({}))

    def test_open_plain_message_raises(self) -> None:
        with self.assertRaises(pqc.PQCMessageError):
            pqc.open_message_content({"msgtype": "m.text", "body": "hi"}, self.bot)

    def test_tampered_envelope_rejected(self) -> None:
        content = pqc.build_message_content("authentic", self.bot.bundle())
        ct = content[pqc.PQC_CONTENT_KEY]["envelope"]["ct"]
        content[pqc.PQC_CONTENT_KEY]["envelope"]["ct"] = ("A" if ct[0] != "A" else "B") + ct[1:]
        with self.assertRaises(pqc.PQCMessageError):
            pqc.open_message_content(content, self.bot)


class BotIdentity(unittest.TestCase):
    def test_load_creates_then_persists(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            data = Path(d)
            ident1 = pqc.load_bot_identity(data)
            self.assertTrue(pqc.bot_identity_path(data).is_file())
            ident2 = pqc.load_bot_identity(data)
            # Same identity is reloaded, not regenerated.
            self.assertEqual(ident1.x25519_priv, ident2.x25519_priv)
            self.assertEqual(ident1.ml_kem_dk, ident2.ml_kem_dk)

    def test_round_trip_with_persisted_identity(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            bot = pqc.load_bot_identity(Path(d))
            content = pqc.build_message_content("survives restart", bot.bundle())
            reloaded = pqc.load_bot_identity(Path(d))
            self.assertEqual(pqc.open_message_content(content, reloaded), "survives restart")


if __name__ == "__main__":
    unittest.main()
