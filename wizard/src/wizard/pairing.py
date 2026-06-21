"""Box-to-box pairing helpers.

The pair code is a small JSON blob the operator transcribes (or scans as
a QR) between boxes.  Each box generates a code, the other accepts it,
and they're both added to each other's `federation_domain_whitelist`.

v0.2 generalises the v0.1 design in two ways while staying backward
compatible:

  * **Transport-agnostic address.**  A peer is identified by an `address`
    plus a `tls` hint (`onion` for a Tor hidden service whose cert is
    self-signed, `clearnet` for a normal DNS name with a CA-issued cert),
    not by a hard-coded `.onion`.  v1 codes (which carry only `onion`) are
    still accepted.
  * **Carries identity keys.**  A v2 code may embed the peer's `pp_crypto`
    `PublicBundle` (`keys`), so the QR the operator visually verifies is the
    trust root for the peer's post-quantum identity keys as well as its
    address.

The trust root is still the operator's eyeballs — they read both codes off
two devices they control.  Synapse's own server-key exchange takes over once
federation begins.
"""
from __future__ import annotations

import base64
import json
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

PAIR_VERSION = 2
SUPPORTED_PAIR_VERSIONS = (1, 2)
PAIR_LIFETIME_SECONDS = 15 * 60  # 15 minutes

VALID_TLS = ("onion", "clearnet")


@dataclass(slots=True)
class Pairing:
    address: str
    added_at: int
    nonce: str
    tls: str = "onion"
    keys: Optional[dict[str, Any]] = field(default=None)

    @property
    def onion(self) -> str:
        """Back-compat alias: older callers/tests refer to `.onion`."""
        return self.address

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "address": self.address,
            # Mirror into the legacy key so an older render_config (which reads
            # `onion`) keeps working after an upgrade/rollback.
            "onion": self.address,
            "added_at": self.added_at,
            "nonce": self.nonce,
            "tls": self.tls,
        }
        if self.keys is not None:
            d["keys"] = self.keys
        return d


def infer_tls(address: str) -> str:
    """A Tor hidden service is self-signed; everything else uses a CA cert."""
    return "onion" if address.endswith(".onion") else "clearnet"


def _validate_address(address: str, tls: str) -> None:
    if not isinstance(address, str) or not address:
        raise ValueError("address required")
    if tls not in VALID_TLS:
        raise ValueError(f"unknown tls mode: {tls!r}")
    if tls == "onion":
        if not address.endswith(".onion"):
            raise ValueError("onion tls requires an .onion address")
    else:  # clearnet
        if address.endswith(".onion"):
            raise ValueError("clearnet tls must not be an .onion address")
        if "." not in address or " " in address:
            raise ValueError("clearnet address must be a hostname")


def code_address(code: dict[str, Any]) -> str:
    """The peer address from a code, regardless of v1 (`onion`) or v2 (`address`)."""
    return code.get("address") or code.get("onion", "")


def generate_code(
    address: str,
    *,
    tls: Optional[str] = None,
    public_bundle: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Build the JSON blob the peer will paste into their wizard."""
    tls = tls or infer_tls(address)
    _validate_address(address, tls)
    code: dict[str, Any] = {
        "version": PAIR_VERSION,
        "address": address,
        "tls": tls,
        "expires_at": int(time.time()) + PAIR_LIFETIME_SECONDS,
        "nonce": secrets.token_hex(16),
    }
    if public_bundle is not None:
        code["keys"] = public_bundle
    return code


def _active_code_path(shared: Path) -> Path:
    return shared / "active_pair_code.json"


def load_or_mint_code(
    shared: Path,
    address: str,
    *,
    tls: Optional[str] = None,
    public_bundle: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """Return the currently-offered pair code, minting a new one if absent
    or expired.  Cached in /shared so that a wizard page reload doesn't
    invalidate the code the operator just sent to their peer.
    """
    p = _active_code_path(shared)
    now = int(time.time())
    if p.is_file():
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            data = None
        if (
            isinstance(data, dict)
            and data.get("version") == PAIR_VERSION
            and code_address(data) == address
            and isinstance(data.get("expires_at"), int)
            and data["expires_at"] > now + 30  # 30 s headroom
        ):
            return data
    code = generate_code(address, tls=tls, public_bundle=public_bundle)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(code), encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(p)
    return code


def discard_active_code(shared: Path) -> None:
    """Drop the cached code so the next view mints a fresh one."""
    p = _active_code_path(shared)
    if p.is_file():
        p.unlink()


def encode_code(code: dict[str, Any]) -> str:
    """Serialize a pair code to a single base64 string for transport."""
    return base64.urlsafe_b64encode(
        json.dumps(code, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")


def decode_code(blob: str) -> dict[str, Any]:
    """Inverse of `encode_code`.  Raises ValueError on bad input.

    Accepts both v1 (`onion`-only) and v2 (`address`/`tls`/optional `keys`)
    codes so a v0.2 box can still pair with a v0.1 peer.
    """
    blob = blob.strip()
    try:
        decoded = base64.urlsafe_b64decode(blob.encode("ascii") + b"==")
    except Exception as exc:
        raise ValueError(f"could not base64-decode pair code: {exc}") from exc
    try:
        data = json.loads(decoded.decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"pair code is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("pair code must be a JSON object")

    version = data.get("version")
    if version not in SUPPORTED_PAIR_VERSIONS:
        raise ValueError(f"unsupported pair-code version: {version}")

    if version == 1:
        address = data.get("onion", "")
        tls = "onion"
    else:
        address = data.get("address", "")
        tls = data.get("tls") or infer_tls(address) if address else "onion"
    try:
        _validate_address(address, tls)
    except ValueError as exc:
        raise ValueError(f"pair code address invalid: {exc}") from exc

    expires_at = data.get("expires_at", 0)
    if not isinstance(expires_at, int) or expires_at < int(time.time()):
        raise ValueError("pair code is expired")
    nonce = data.get("nonce", "")
    if not isinstance(nonce, str) or len(nonce) < 8:
        raise ValueError("pair code is missing a nonce")
    keys = data.get("keys")
    if keys is not None and not isinstance(keys, dict):
        raise ValueError("pair code keys must be an object")
    return data


def load_pairings(shared: Path) -> list[Pairing]:
    p = shared / "pairings.json"
    if not p.is_file():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return []
    out: list[Pairing] = []
    for entry in data.get("peers", []):
        try:
            address = entry.get("address") or entry["onion"]
            out.append(
                Pairing(
                    address=address,
                    added_at=int(entry.get("added_at", 0)),
                    nonce=entry.get("nonce", ""),
                    tls=entry.get("tls") or infer_tls(address),
                    keys=entry.get("keys"),
                )
            )
        except (KeyError, TypeError, ValueError):
            continue
    return out


def save_pairing(shared: Path, code: dict[str, Any]) -> Pairing:
    """Append a verified peer to /shared/pairings.json (idempotent on address)."""
    pairings = load_pairings(shared)
    address = code_address(code)
    nonce = code["nonce"]
    tls = code.get("tls") or infer_tls(address)
    keys = code.get("keys")

    # Refuse to re-add the same nonce — single-use, prevents replay.
    if any(p.nonce == nonce for p in pairings):
        raise ValueError("this pair code has already been consumed")
    # Re-pairing the same address with a fresh nonce just refreshes the entry.
    pairings = [p for p in pairings if p.address != address]

    new = Pairing(address=address, added_at=int(time.time()), nonce=nonce, tls=tls, keys=keys)
    pairings.append(new)

    _write_pairings(shared, pairings)
    return new


def remove_pairing(shared: Path, address: str) -> bool:
    pairings = load_pairings(shared)
    remaining = [p for p in pairings if p.address != address]
    if len(remaining) == len(pairings):
        return False
    _write_pairings(shared, remaining)
    return True


def _write_pairings(shared: Path, pairings: list[Pairing]) -> None:
    out_path = shared / "pairings.json"
    payload = {"peers": [p.to_dict() for p in pairings]}
    tmp = out_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(out_path)
