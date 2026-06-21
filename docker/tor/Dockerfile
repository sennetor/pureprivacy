FROM alpine:3.20

RUN apk add --no-cache \
        bash \
        gettext \
        tor \
        tini \
    # lyrebird is the Tor Project's current obfs4 pluggable-transport binary
    # (the obfs4proxy successor; still speaks the obfs4 protocol).  It is a
    # self-contained Go binary not yet in the 3.20 repos, so we pull just it
    # from edge/community.  Used only for censorship circumvention when the
    # operator supplies bridge lines and sets TOR_USE_BRIDGES=1 (see
    # entrypoint.sh); default deployments never touch it.
    && apk add --no-cache \
        --repository=https://dl-cdn.alpinelinux.org/alpine/edge/community \
        lyrebird

# Tor runs as the unprivileged `tor` user shipped with the alpine package.
# The hidden-service directory must be 0700 owned by that user or tor refuses
# to start.  We chown in the entrypoint because the volume mount may not
# match at build time.

COPY torrc.tmpl /etc/tor/torrc.tmpl
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh

VOLUME ["/var/lib/tor"]

EXPOSE 9050

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/entrypoint.sh"]
