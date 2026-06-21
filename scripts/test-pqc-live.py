#!/usr/bin/env python3
"""Live bot-path post-quantum round-trip test.

Proves the hybrid PQC envelope survives a real trip through Synapse and
Megolm:

  1. admin logs in, creates an *encrypted* room, invites the MCP bot
  2. bot auto-joins
  3. via MCP: pqc_identity -> bot's PublicBundle
  4. via MCP: send_secure_message sealing a secret to that bundle
  5. via MCP: get_room_history -> the event carries `pqc_plaintext` == secret

Talks to Synapse through `docker exec` (its client API isn't host-published)
and to the MCP server over the loopback port it publishes.  Requires the stack
to be up and wizard setup complete.
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
import urllib.request

PROJECT = "pureprivacy"
SYNAPSE = f"{PROJECT}-synapse"
WIZARD = f"{PROJECT}-wizard"
MCP_C = f"{PROJECT}-mcp"
TOR = f"{PROJECT}-tor"
MCP_URL = "http://127.0.0.1:8089/mcp"
ADMIN_USER = "admin"
ADMIN_PASS = "test-password-12345"
SECRET = f"live post-quantum secret {int(time.time())}"


def dexec(container: str, *cmd: str) -> str:
    out = subprocess.run(
        ["docker", "exec", container, *cmd],
        capture_output=True, text=True, check=True,
    )
    return out.stdout


def synapse_curl(method: str, path: str, body: str | None = None, token: str | None = None) -> dict:
    url = f"http://localhost:8008{path}"
    if token:
        url += ("&" if "?" in url else "?") + f"access_token={token}"
    args = ["curl", "-fsS", "-X", method, url]
    if body is not None:
        args += ["--data-binary", body]
    return json.loads(dexec(SYNAPSE, *args))


def fail(msg: str) -> None:
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


# -- MCP Streamable-HTTP client -------------------------------------------
class MCP:
    def __init__(self, token: str) -> None:
        self.token = token
        self.sid: str | None = None

    def _post(self, payload: dict) -> tuple[dict | None, dict]:
        data = json.dumps(payload).encode()
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self.sid:
            headers["Mcp-Session-Id"] = self.sid
        req = urllib.request.Request(MCP_URL, data=data, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=30) as resp:
            sid = resp.headers.get("mcp-session-id")
            if sid:
                self.sid = sid
            raw = resp.read().decode()
        # Streamable HTTP returns SSE: find the data: line(s).
        parsed = None
        for line in raw.splitlines():
            if line.startswith("data:"):
                parsed = json.loads(line[5:].strip())
        return parsed, {}

    def initialize(self) -> None:
        self._post({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                       "clientInfo": {"name": "pqc-live", "version": "1"}},
        })
        if not self.sid:
            fail("MCP did not return a session id")
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def call(self, name: str, args: dict, _id: int = 10) -> dict:
        resp, _ = self._post({
            "jsonrpc": "2.0", "id": _id, "method": "tools/call",
            "params": {"name": name, "arguments": args},
        })
        if not resp or "result" not in resp:
            fail(f"tools/call {name} failed: {resp}")
        return resp["result"]["structuredContent"]


def main() -> None:
    onion = dexec(TOR, "cat", "/shared/onion_hostname").strip()
    bot_id = json.loads(
        dexec(WIZARD, "cat", "/shared/secrets/mcp_bot_credentials.json")
    )["user_id"]
    token = dexec(MCP_C, "cat", "/shared/secrets/mcp_bearer_token").strip()
    print(f"onion={onion}\nbot={bot_id}")

    print("→ admin login")
    login = synapse_curl(
        "POST", "/_matrix/client/r0/login",
        json.dumps({"type": "m.login.password",
                    "identifier": {"type": "m.id.user", "user": ADMIN_USER},
                    "password": ADMIN_PASS}),
    )
    admin_token = login["access_token"]

    print("→ create encrypted room + invite bot")
    room = synapse_curl(
        "POST", "/_matrix/client/r0/createRoom",
        json.dumps({
            "name": f"pqc-live-{int(time.time())}",
            "invite": [bot_id],
            "initial_state": [{
                "type": "m.room.encryption", "state_key": "",
                "content": {"algorithm": "m.megolm.v1.aes-sha2"},
            }],
        }),
        token=admin_token,
    )
    room_id = room["room_id"]
    print(f"  room={room_id}")

    print("→ wait for bot to join")
    for attempt in range(20):
        time.sleep(2)
        joined = synapse_curl(
            "GET", f"/_matrix/client/r0/rooms/{room_id}/joined_members",
            token=admin_token,
        )["joined"]
        if bot_id in joined:
            print(f"  bot joined (attempt {attempt + 1})")
            break
    else:
        fail("bot never joined")

    mcp = MCP(token)
    mcp.initialize()

    print("→ pqc_identity")
    bundle = mcp.call("pqc_identity", {})
    assert "x25519_pub" in bundle and "ml_kem_ek" in bundle, bundle
    print(f"  suites={bundle['suites']}")

    print("→ send_secure_message (sealed to bot's own bundle)")
    sent = mcp.call("send_secure_message",
                    {"room_id": room_id, "body": SECRET, "recipient": bundle})
    print(f"  event={sent['event_id']} suite={sent['suite']}")

    print("→ get_room_history → look for decrypted plaintext")
    found = None
    for attempt in range(10):
        time.sleep(2)
        hist = mcp.call("get_room_history", {"room_id": room_id, "limit": 20})
        for ev in hist["events"]:
            if ev.get("pqc_plaintext") == SECRET:
                found = ev
                break
        if found:
            break

    if not found:
        fail("enveloped message did not round-trip / decrypt on the bot path")
    print(f"\n✓ LIVE PQC ROUND-TRIP PASSED — decrypted: {found['pqc_plaintext']!r}")


if __name__ == "__main__":
    main()
