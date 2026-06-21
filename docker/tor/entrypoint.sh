#!/usr/bin/env bash
# Tor entrypoint: ensure hidden-service directory has the right ownership
# and mode, start tor, and publish the resulting .onion hostname into
# /shared/onion_hostname so that Synapse and the wizard can read it.
set -euo pipefail

HSDIR="/var/lib/tor/pureprivacy"
SHARED="${SHARED:-/shared}"

mkdir -p "${HSDIR}"
chown -R tor:tor /var/lib/tor
chmod 0700 "${HSDIR}"

mkdir -p "${SHARED}"

# Render torrc from the template on every boot.  HiddenServicePort lines
# carry literal container IPs, so a second instance running on a
# different docker subnet (PUREPRIVACY_NET_PREFIX != 172.30.0) needs its
# own torrc with its own targets.  envsubst keeps the template static
# in-image and lets a single compose file serve any subnet.
export PUREPRIVACY_NET_PREFIX="${PUREPRIVACY_NET_PREFIX:-172.30.0}"
envsubst '${PUREPRIVACY_NET_PREFIX}' \
    < /etc/tor/torrc.tmpl \
    > /etc/tor/torrc
chmod 0644 /etc/tor/torrc

# Optional pluggable-transport bridges for censorship circumvention.
# Wired in only when TOR_USE_BRIDGES is truthy AND the operator has provided
# bridge lines in ${SHARED}/bridges.conf (obtain obfs4 lines from
# https://bridges.torproject.org).  Default deployments skip this entirely
# and behave exactly as before — vanilla Tor, no bridges.
BRIDGES_FILE="${SHARED}/bridges.conf"
if [[ "${TOR_USE_BRIDGES:-0}" =~ ^(1|true|yes|TRUE|YES)$ ]]; then
    if [[ -s "${BRIDGES_FILE}" ]] && grep -qE '^[[:space:]]*Bridge ' "${BRIDGES_FILE}"; then
        {
            echo ""
            echo "# --- pluggable-transport bridges (TOR_USE_BRIDGES=1) ---"
            echo "UseBridges 1"
            echo "ClientTransportPlugin obfs4 exec /usr/bin/lyrebird"
            grep -E '^[[:space:]]*Bridge ' "${BRIDGES_FILE}"
        } >> /etc/tor/torrc
        echo "tor: pluggable-transport bridges enabled from ${BRIDGES_FILE}"
    else
        echo "tor: TOR_USE_BRIDGES set but no usable Bridge lines in ${BRIDGES_FILE}; starting without bridges" >&2
    fi
fi

start_publisher() {
    # Wait for tor to mint the hostname, then copy it to the shared volume.
    # Re-run on each container start to keep the file fresh even if it was
    # accidentally deleted from /shared.
    local i=0
    while [[ ! -s "${HSDIR}/hostname" ]]; do
        i=$((i + 1))
        if [[ $i -gt 60 ]]; then
            echo "tor: timed out waiting for hostname" >&2
            return 1
        fi
        sleep 1
    done
    local host
    host="$(tr -d '[:space:]' < "${HSDIR}/hostname")"
    if [[ -z "${host}" ]]; then
        echo "tor: empty hostname" >&2
        return 1
    fi
    printf '%s\n' "${host}" > "${SHARED}/onion_hostname"
    chmod 0644 "${SHARED}/onion_hostname"
    echo "tor: published ${host} to ${SHARED}/onion_hostname"
}

start_publisher &

exec tor -f /etc/tor/torrc
