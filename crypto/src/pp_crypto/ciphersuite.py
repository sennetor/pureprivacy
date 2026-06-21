"""Versioned, negotiable ciphersuites for PurePrivacy's application-layer crypto.

The platform must outlive any single primitive.  NIST finalists have been
broken outright (SIKE fell to a laptop in 2022; Rainbow before it),
parameters get deprecated, and hardware keeps moving.  So every enveloped
message names the *suite* that produced it, and two peers negotiate the
strongest suite they both support before they talk.  Swapping a primitive
is then a registry entry plus a negotiation bump, not a flag-day break.

A suite id is a stable, human-readable string:

    PP1-X25519-MLKEM768-HKDF_SHA256-AES256GCM
    │   │      │         │           └ AEAD
    │   │      │         └ KDF used to combine the two shared secrets
    │   │      └ post-quantum KEM
    │   └ classical KEM
    └ envelope wire-format version

Every suite is **hybrid**: a classical KEM *and* a post-quantum KEM, combined
so that breaking either one alone does not compromise the message.  We never
ship a PQC-only suite — the post-quantum schemes are too young to trust alone.
"""
from __future__ import annotations

from dataclasses import dataclass


class NoCommonSuite(Exception):
    """Two peers share no mutually-supported ciphersuite."""


class UnknownSuite(Exception):
    """A suite id was referenced that this build does not implement."""


@dataclass(frozen=True, slots=True)
class Suite:
    """One fully-specified, implemented ciphersuite.

    `priority` orders negotiation: higher wins.  Only suites that are
    actually implemented in `envelope.py` belong in the registry — we never
    advertise a suite we cannot honour.
    """

    suite_id: str
    wire_version: int
    classical_kem: str
    pq_kem: str
    kdf: str
    aead: str
    priority: int


# The one implemented suite today.  Adding MLKEM1024 or a ChaCha20 AEAD later
# is a new entry here plus a branch in envelope.py — clients negotiate it in
# automatically once both sides ship it.
PP1 = Suite(
    suite_id="PP1-X25519-MLKEM768-HKDF_SHA256-AES256GCM",
    wire_version=1,
    classical_kem="X25519",
    pq_kem="ML-KEM-768",
    kdf="HKDF-SHA256",
    aead="AES-256-GCM",
    priority=100,
)

REGISTRY: dict[str, Suite] = {PP1.suite_id: PP1}

DEFAULT_SUITE_ID = PP1.suite_id


def supported_suite_ids() -> list[str]:
    """Suite ids this build implements, strongest first.

    This is exactly what a peer advertises during capability discovery.
    """
    return [s.suite_id for s in sorted(REGISTRY.values(), key=lambda s: -s.priority)]


def get_suite(suite_id: str) -> Suite:
    try:
        return REGISTRY[suite_id]
    except KeyError:
        raise UnknownSuite(suite_id) from None


def is_supported(suite_id: str) -> bool:
    return suite_id in REGISTRY


def negotiate(local: list[str], remote: list[str]) -> str:
    """Pick the highest-priority suite that BOTH sides advertise.

    `local` / `remote` are ordered advertisements but we do not trust their
    ordering — we rank by our own registry priority so a peer cannot trick us
    into a weaker suite by reordering its list (downgrade resistance).
    """
    mutual = [sid for sid in local if sid in remote and sid in REGISTRY]
    if not mutual:
        raise NoCommonSuite(
            f"no shared ciphersuite (local={local}, remote={remote})"
        )
    return max(mutual, key=lambda sid: REGISTRY[sid].priority)
