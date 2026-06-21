FROM caddy:2.8-alpine

# bash for the entrypoint, openssl to mint the self-signed cert used in
# local/dev mode (production mode uses Caddy's automatic HTTPS instead).
RUN apk add --no-cache bash openssl

COPY entrypoint.sh /pureprivacy/entrypoint.sh
RUN chmod 0755 /pureprivacy/entrypoint.sh

EXPOSE 80 443

ENTRYPOINT ["/pureprivacy/entrypoint.sh"]
