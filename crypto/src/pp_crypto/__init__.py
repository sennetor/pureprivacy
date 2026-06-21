"""pp_crypto — PurePrivacy application-layer crypto.

A small, dependency-light layer that gives the platform two things Matrix's
built-in Olm/Megolm does not: **crypto-agility** (versioned, negotiable
ciphersuites) and a **hybrid post-quantum** message envelope that rides inside
Megolm.  See `ciphersuite`, `identity`, and `envelope`.
"""
from __future__ import annotations

from . import ciphersuite, envelope, identity
from .envelope import EnvelopeError, open, seal
from .identity import HybridIdentity, PublicBundle

__all__ = [
    "ciphersuite",
    "envelope",
    "identity",
    "seal",
    "open",
    "EnvelopeError",
    "HybridIdentity",
    "PublicBundle",
]
