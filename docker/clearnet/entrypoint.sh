#!/usr/bin/env bash
# clearnet — a non-Tor reachable path to Synapse.
#
# PurePrivacy v0.2 is transport-agnostic: alongside the Tor hidden service,
# the box can also be reached over a normal clearnet domain.  This Caddy
# sidecar terminates TLS for that domain and reverse-proxies to
# http://synapse:8008.
#
# Two modes (CLEARNET_TLS_MODE):
#   * selfsigned (default) — mint a self-signed cert for CLEARNET_DOMAIN and
#     serve it.  Lets us validate the non-Tor path LOCALLY with `curl -k`
#     against a published loopback port, with no public domain required.
#   * acme — production: a real CLEARNET_DOMAIN with Caddy's automatic HTTPS
#     (Let's Encrypt).  Needs public reachability on :80 and :443, so it is
#     deliberately NOT exercised by the local test suite.
set -euo pipefail

DOMAIN="${CLEARNET_DOMAIN:-localhost}"
MODE="${CLEARNET_TLS_MODE:-selfsigned}"
EMAIL="${CLEARNET_ACME_EMAIL:-}"

mkdir -p /etc/clearnet

if [[ "${MODE}" == "acme" ]]; then
    # Production. Caddy obtains and renews a Let's Encrypt cert for DOMAIN.
    cat > /etc/clearnet/Caddyfile <<EOF
{
    admin off
$( [[ -n "${EMAIL}" ]] && printf '    email %s\n' "${EMAIL}" )
}

${DOMAIN} {
    reverse_proxy synapse:8008
}
EOF
    echo "clearnet: ACME mode for ${DOMAIN} (automatic HTTPS via Let's Encrypt)"
else
    # Local/dev. Self-signed cert so the non-Tor path is reachable without a
    # public domain. ECDSA P-256 (not Ed25519) for the widest client
    # compatibility — Windows schannel and older Android TLS stacks reject
    # Ed25519 server certs, and clearnet is meant to be broadly reachable.
    if [[ ! -f /etc/clearnet/cert.pem ]]; then
        echo "clearnet: minting self-signed ECDSA P-256 cert for ${DOMAIN}"
        openssl req -x509 -nodes \
            -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
            -keyout /etc/clearnet/key.pem \
            -out /etc/clearnet/cert.pem \
            -days 365 \
            -subj "/CN=${DOMAIN}" \
            -addext "subjectAltName=DNS:${DOMAIN},DNS:localhost" \
            2>&1 | sed 's/^/  /'
        chmod 0600 /etc/clearnet/key.pem
    fi
    cat > /etc/clearnet/Caddyfile <<EOF
{
    auto_https off
    admin off
}

:443 {
    tls /etc/clearnet/cert.pem /etc/clearnet/key.pem
    reverse_proxy synapse:8008
}

:80 {
    reverse_proxy synapse:8008
}
EOF
    echo "clearnet: self-signed mode for ${DOMAIN} → synapse:8008 (curl -k to test)"
fi

exec caddy run --config /etc/clearnet/Caddyfile --adapter caddyfile
