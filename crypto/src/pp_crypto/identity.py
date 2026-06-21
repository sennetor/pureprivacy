"""Long-term hybrid identity keys for a PurePrivacy participant.

Each participant (the MCP bot today; a human's device later) holds one
long-term hybrid keypair: a classical X25519 key and a post-quantum
ML-KEM-768 key.  The *public* halves form a `PublicBundle` that travels in
the pairing QR code, so the operator's eyeballs remain the trust root for
keys as well as for the peer address.  The *private* halves are stored beside
the other appliance secrets (0600) and never leave the box.

Storing both keys — not deriving one from the other — keeps the classical and
post-quantum trust domains independent, which is the whole point of a hybrid
construction.
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from kyber_py.ml_kem import ML_KEM_768

from . import ciphersuite


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


@dataclass(frozen=True, slots=True)
class PublicBundle:
    """A peer's public identity: what we need to seal a message to them.

    `suites` is the peer's advertised ciphersuite list (strongest first),
    carried alongside the keys so negotiation needs no extra round trip.
    """

    x25519_pub: bytes
    ml_kem_ek: bytes
    suites: list[str]

    def to_dict(self) -> dict:
        return {
            "x25519_pub": _b64(self.x25519_pub),
            "ml_kem_ek": _b64(self.ml_kem_ek),
            "suites": list(self.suites),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "PublicBundle":
        return cls(
            x25519_pub=_unb64(d["x25519_pub"]),
            ml_kem_ek=_unb64(d["ml_kem_ek"]),
            suites=list(d.get("suites", [])),
        )


@dataclass(slots=True)
class HybridIdentity:
    """A participant's full (private) hybrid identity."""

    x25519_priv: bytes  # 32-byte raw X25519 scalar
    ml_kem_dk: bytes  # 2400-byte ML-KEM-768 decapsulation key
    ml_kem_ek: bytes  # 1184-byte ML-KEM-768 encapsulation key (public)

    @classmethod
    def generate(cls) -> "HybridIdentity":
        x = X25519PrivateKey.generate()
        x_raw = x.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        ek, dk = ML_KEM_768.keygen()
        return cls(x25519_priv=x_raw, ml_kem_dk=dk, ml_kem_ek=ek)

    # -- public view -------------------------------------------------------
    def _x25519_private_key(self) -> X25519PrivateKey:
        return X25519PrivateKey.from_private_bytes(self.x25519_priv)

    def x25519_public_bytes(self) -> bytes:
        pub = self._x25519_private_key().public_key()
        return pub.public_bytes(Encoding.Raw, PublicFormat.Raw)

    def bundle(self) -> PublicBundle:
        """The PublicBundle to hand a peer (e.g. embed in a pairing QR)."""
        return PublicBundle(
            x25519_pub=self.x25519_public_bytes(),
            ml_kem_ek=self.ml_kem_ek,
            suites=ciphersuite.supported_suite_ids(),
        )

    # -- persistence (private; store 0600 beside other secrets) ------------
    def to_dict(self) -> dict:
        return {
            "x25519_priv": _b64(self.x25519_priv),
            "ml_kem_dk": _b64(self.ml_kem_dk),
            "ml_kem_ek": _b64(self.ml_kem_ek),
        }

    @classmethod
    def from_dict(cls, d: dict) -> "HybridIdentity":
        return cls(
            x25519_priv=_unb64(d["x25519_priv"]),
            ml_kem_dk=_unb64(d["ml_kem_dk"]),
            ml_kem_ek=_unb64(d["ml_kem_ek"]),
        )

    def save(self, path: Path) -> None:
        """Atomically write the private identity with 0600 perms.

        Mirrors the write-tmp-then-rename + chmod pattern used throughout the
        wizard's secrets handling.
        """
        path = Path(path)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(self.to_dict()), encoding="utf-8")
        tmp.chmod(0o600)
        tmp.replace(path)

    @classmethod
    def load(cls, path: Path) -> "HybridIdentity":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    @classmethod
    def load_or_create(cls, path: Path) -> "HybridIdentity":
        path = Path(path)
        if path.is_file():
            return cls.load(path)
        ident = cls.generate()
        ident.save(path)
        return ident
