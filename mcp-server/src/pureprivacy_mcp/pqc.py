"""Post-quantum message envelope, mapped onto Matrix message content.

This is the bot-path proof-of-concept for PurePrivacy's hybrid post-quantum
layer.  A sealed `pp_crypto` envelope is carried *inside* an ordinary
`m.room.message`, so it rides inside Megolm (double encryption) and a legacy
Element client shows a harmless fallback body instead of garbage.

Wire shape of an enveloped message's `content`:

    {
      "msgtype": "m.text",
      "body": "<benign fallback text>",
      "io.pureprivacy.pqc": {"v": 1, "envelope": { ...pp_crypto envelope... }}
    }

A PurePrivacy-aware client detects the `io.pureprivacy.pqc` key, opens the
envelope with its `HybridIdentity`, and renders the plaintext.  Everyone else
sees only the fallback body and the Megolm-encrypted blob.

This module imports only `pp_crypto` (no matrix-nio), so its logic is unit
tested without a running homeserver.
"""
from __future__ import annotations

from pathlib import Path

from pp_crypto import EnvelopeError, HybridIdentity, PublicBundle, open as open_envelope, seal

PQC_CONTENT_KEY = "io.pureprivacy.pqc"
PQC_WIRE_VERSION = 1
FALLBACK_BODY = (
    "\U0001F512 PurePrivacy post-quantum encrypted message "
    "— open in a PurePrivacy client to read it."
)


class PQCMessageError(Exception):
    """An enveloped message could not be built or opened."""


# -- bot identity ----------------------------------------------------------

def bot_identity_path(data_dir: Path) -> Path:
    return Path(data_dir) / "pqc_identity.json"


def load_bot_identity(data_dir: Path) -> HybridIdentity:
    """Load (or first-time create) the bot's long-term hybrid identity.

    Stored 0600 alongside the bot's other persistent state in the mcp data
    volume, so it survives restarts exactly like the Olm key store does.
    """
    return HybridIdentity.load_or_create(bot_identity_path(data_dir))


# -- message <-> envelope ---------------------------------------------------

def build_message_content(
    plaintext: str,
    recipient: PublicBundle,
    *,
    suite_id: str | None = None,
) -> dict:
    """Seal `plaintext` to `recipient` and wrap it as Matrix message content."""
    try:
        envelope = seal(plaintext.encode("utf-8"), recipient, suite_id=suite_id)
    except EnvelopeError as exc:
        raise PQCMessageError(f"could not seal message: {exc}") from exc
    return {
        "msgtype": "m.text",
        "body": FALLBACK_BODY,
        PQC_CONTENT_KEY: {"v": PQC_WIRE_VERSION, "envelope": envelope},
    }


def is_enveloped(content: dict) -> bool:
    """True if `content` carries a PurePrivacy post-quantum envelope."""
    block = content.get(PQC_CONTENT_KEY) if isinstance(content, dict) else None
    return (
        isinstance(block, dict)
        and block.get("v") == PQC_WIRE_VERSION
        and isinstance(block.get("envelope"), dict)
    )


def open_message_content(content: dict, identity: HybridIdentity) -> str:
    """Open an enveloped message addressed to `identity`. Returns plaintext.

    Raises PQCMessageError if the content is not enveloped or cannot be
    decrypted (wrong recipient, tampered, malformed).
    """
    if not is_enveloped(content):
        raise PQCMessageError("content is not a PurePrivacy envelope")
    envelope = content[PQC_CONTENT_KEY]["envelope"]
    try:
        return open_envelope(envelope, identity).decode("utf-8")
    except EnvelopeError as exc:
        raise PQCMessageError(f"could not open message: {exc}") from exc
