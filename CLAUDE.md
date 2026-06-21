# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

PurePrivacy is a self-hosted, Tor-only, end-to-end-encrypted Matrix communication appliance. It packages a Synapse homeserver behind a Tor v3 hidden service (so phones reach it without port-forwarding or DNS) plus an MCP server that lets a local AI agent read/write the user's messages. The whole thing is a Docker Compose stack driven by one bash CLI. The appliance promise — one-command install, easy to use, survives reboots — is the highest bar; don't break it.

There is no clearnet path by default: nothing binds to a non-loopback host interface except the loopback wizard (`127.0.0.1:8088`) and loopback MCP (`127.0.0.1:8089`). Federation and voice ride Tor. (v0.2 adds an **opt-in** clearnet transport — see below.)

## v0.2 rebuild — post-quantum + transport-agnostic

The repo is evolving (branch `v0.2-rebuild`) from "Tor-only Matrix appliance" toward a sovereign-comms platform. Three additions, all validated in Docker:

- **`crypto/` — `pp_crypto` package**: crypto-agility (versioned, negotiable ciphersuites) + a **hybrid post-quantum envelope** (X25519 **+** ML-KEM-768 via `kyber-py`, HKDF-SHA256, AES-256-GCM). The envelope rides *inside* Megolm, so content survives even a quantum break of Matrix's own crypto. Pure Python, fully unit-tested (`crypto/tests`).
- **MCP bot-path PQC** (`mcp-server/src/pureprivacy_mcp/pqc.py`): two new tools — `pqc_identity` (returns the bot's `PublicBundle`) and `send_secure_message` (seals to a peer's bundle) — plus auto-decrypt in `get_room_history`. **11 MCP tools total now** (was 9; `test-e2e.sh` asserts 11). `pp_crypto` is vendored into the mcp image (mcp builds from repo root — see `docker-compose.yml` mcp `build.context: .` + `.dockerignore`). Live round-trip proven by `scripts/test-pqc-live.py`.
- **Transports** (`up --clearnet` / `up --bridges`): `docker/clearnet/` is a Caddy reverse-proxy giving a **non-Tor** reachable path (self-signed ECDSA locally, `CLEARNET_TLS_MODE=acme` for real Let's Encrypt); `docker/tor/` gained optional obfs4 bridges (`lyrebird`, gated by `TOR_USE_BRIDGES` + `/shared/bridges.conf`). Pairing is now transport-agnostic: `pairing.py` v2 carries `address`/`tls` + the peer's `PublicBundle` keys (v1 `.onion` codes still accepted).
- **`android/`**: a scaffold + a pure-JVM `:pqcrypto` Kotlin port of the envelope (BouncyCastle), wire-compatible with the Python side. Validate the crypto with `./gradlew :pqcrypto:test` (no Android device needed). The Matrix-client UI is a documented stub; on-device build is deferred.

**Validate v0.2 work in Docker** (the Windows host gives false unit-test failures — POSIX perms/symlinks): run unit suites in a `python:3.12-slim` container; bring the stack up with `docker compose up -d` (volumes persist, re-up is fast); run `scripts/test-pqc-live.py` (host python, `PYTHONIOENCODING=utf-8`) for the live PQC round-trip. The bash test scripts need `WIZARD/TOR/SYNAPSE/MCP/COTURN` exported as the full container names (e.g. `WIZARD=pureprivacy-wizard`).

**Deferred** (need resources absent in dev): real Let's Encrypt + clearnet `server_name` identity (needs a public domain → a `server_identity.json` boot shim, partially scoped in `M0`); cross-language `kyber-py`↔BouncyCastle ML-KEM interop test; the Android client UI/APK.

## Commands

The CLI is `scripts/pureprivacy` (a ~1500-line bash dispatcher; `./scripts/install.sh` symlinks it onto `PATH` as `pureprivacy`). Key subcommands: `init` (first-boot: build, mint onion, create admin, print secrets), `up`/`down`/`start`/`stop`/`restart`, `status`/`info [--secrets]`/`verify`/`wait`/`doctor`/`logs [service]`, `user`, `pair`, `admin reset-password`, `backup [--encrypt]`/`restore`, `reset`. Add `--voice` to `up`/`init` to enable the group-voice profile.

### Tests

`./scripts/test-all.sh` runs all layers in order:
- **Layer 1** — Python unit tests, no Docker. Run directly while iterating:
  - `cd wizard && PYTHONPATH=src python -m unittest discover -s tests -v`
  - `cd mcp-server && PYTHONPATH=src python -m unittest discover -s tests -v` (needs `pp_crypto` on `PYTHONPATH`, i.e. add `crypto/src`)
  - `cd crypto && PYTHONPATH=src python -m unittest discover -s tests -v` (v0.2 PQC envelope)
  - Android crypto (JVM, no device): `cd android && ./gradlew :pqcrypto:test`
- **Layers 2–6** — Docker integration scripts against a running stack: `test-e2e.sh` (stack→wizard→MCP round-trip), `test-features.sh` (token rotation, user CRUD, pairing, recovery), `test-restart.sh`, `test-health.sh`, `test-backup.sh`.

Useful env flags: `PUREPRIVACY_NO_DOCKER=1` (Python-only, skip Docker layers), `PUREPRIVACY_RESET=1` (wipe + rebuild from scratch — destroys local box state). Run a single test file with the `unittest` form above (e.g. `python -m unittest tests.test_recovery -v`).

### Lint (matches CI — see `.github/workflows/ci.yml`)

- Python: `ruff check wizard/src mcp-server/src` and `ruff format`
- Shell: `shellcheck` (CI scans `./scripts`)
- Dockerfiles: `hadolint` (recursive)

## Architecture

Compose stack of ~7 services (default profile) + 3 more under the `voice` profile. Read `docs/architecture.md` for the full picture; the essentials:

- **`init`** — one-shot, idempotent. Generates all secrets (Postgres pw, Synapse secrets, MCP bearer token, LiveKit key/secret) into the `shared` volume on first boot. Everything else `depends_on` it.
- **`tor`** — runs the v3 hidden service mapping the `.onion` to Synapse/Coturn/(LiveKit), and a SOCKS5 proxy. The onion lives in `tor_data`; destroying that volume changes the onion and invalidates all Matrix identities.
- **`privoxy`** — HTTP→SOCKS5 adapter. Synapse only understands `HTTP(S)_PROXY`, so federation traffic goes Synapse → privoxy → Tor.
- **`synapse`** — the Matrix homeserver (static IP `172.30.0.10`). Federation is **allowlist-only**, rendered from `/shared/pairings.json` by `docker/synapse/render_config.py` on every container start.
- **`postgres`** — Synapse's DB.
- **`coturn`** — TURN/STUN for 1:1 voice, TCP-only so it traverses Tor (static `172.30.0.11`).
- **`wizard`** — Flask app, `127.0.0.1:8088` loopback only. Web setup UI **and** the CLI backend: `pureprivacy user`/`pair`/`admin` shell into `wizard.admin_cli`. Has `/var/run/docker.sock` mounted so it can restart Synapse itself after a pairing change.
- **`mcp`** — FastMCP server over Streamable HTTP at `127.0.0.1:8089/mcp`. Logs in as a bot user via matrix-nio, persists its Olm key store in `mcp_data` across restarts, exposes 9 tools (`mcp-server/src/pureprivacy_mcp/tools.py`).
- **`voice` profile** — `livekit` (SFU), `lk-jwt` (Matrix OpenID token → LiveKit JWT), `synapse-fed-proxy` (TLS sidecar so lk-jwt's `matrix://<onion>` resolver works Tor-only). See `docs/voice.md`.

### Code layout

- `scripts/pureprivacy` — the operator CLI. Command handlers are `cmd_*` functions; `main()` dispatches. This is the entry point for almost all user actions.
- `wizard/src/wizard/` — Flask server (`server.py`), CLI backend (`admin_cli.py`), Synapse admin-API client (`synapse.py`), plus focused modules: `recovery.py` (PBKDF2 recovery key), `pairing.py` (pair codes), `secrets.py`, `csrf.py`, `auth.py`, `qr.py`. Jinja templates in `templates/`.
- `mcp-server/src/pureprivacy_mcp/` — `server.py` (FastMCP app + bearer-token middleware with rotation grace window), `matrix_bot.py` (matrix-nio wrapper), `tools.py` (the tool surface), `path_jail.py` (sandboxes file up/download paths), `config.py`.
- `docker/<service>/` — per-service Dockerfile + entrypoint + config templates. `docker/synapse/render_config.py` is the key one (re-renders `homeserver.yaml` from secrets + pairings at every start).

### Cross-cutting things to know

- **Secrets flow through the `shared` volume**, not env vars or compose secrets. The `init` container writes them; other services read `/shared/secrets/...`. Postgres uses the `*_FILE` env convention.
- **Identity is locked at first boot.** `server_name` = the `.onion` and cannot change without `pureprivacy reset`. The Synapse signing key (in `synapse_data`) and recovery key hash (in `/shared/secrets/recovery_hash`) are the things a backup must preserve.
- **MCP token rotation has a grace window.** `MCP_TOKEN_GRACE_SECONDS` (default 600) must be identical between the `wizard` and `mcp` services — both sides honor it.
- **Pairing restarts Synapse automatically.** Accepting a pair writes `/shared/pairings.json`, then the wizard restarts Synapse via the docker socket and blocks until it's healthy. Don't add a manual "now restart Synapse" step.
- **Containers are `pureprivacy-` prefixed, volumes/network `pureprivacy_`** so the stack never collides with other Docker projects. Multi-instance installs override `COMPOSE_PROJECT_NAME` + `PUREPRIVACY_SUBNET`/`PUREPRIVACY_NET_PREFIX` (see `docs/multi-instance.md`).
- **Hardening:** every service runs `cap_drop: ALL` + `no-new-privileges`. Services whose upstream images init-as-root-then-drop-privs re-add a minimal cap set (`x-init-caps` anchor in `docker-compose.yml`); coturn and synapse-fed-proxy additionally need `NET_BIND_SERVICE`.

## Conventions (from CONTRIBUTING.md)

- Keep diffs focused. Match the existing AGPL header on new source files.
- **Don't expand v0.1 scope** (OAuth/MAS, bridges, group push) without opening an issue first.
- **Don't break first-boot.** The end-user demo is `git clone && pureprivacy init`; fold any new setup steps into the init flow, not the README.
- Image tags are pinned intentionally in `.env.example`/compose — bump them together via release PRs.
- This project is licensed AGPL-3.0.
