# testssl.sh at the pinned commit on Debian, with the tools it calls. It runs as an unprivileged user.
# Given an operator CA (`--ca-bundle`), apt fetches over HTTPS verified against it; the image keeps the stock
# sources and no trace of the CA.
FROM debian:bookworm-slim
ARG REPO
ARG COMMIT
RUN --mount=type=secret,id=vf_ca,required=false,mode=0444 if [ -s /run/secrets/vf_ca ]; then export SSL_CERT_FILE=/run/secrets/vf_ca GIT_SSL_CAINFO=/run/secrets/vf_ca CARGO_HTTP_CAINFO=/run/secrets/vf_ca; fi \
 && if [ -s /run/secrets/vf_ca ]; then \
      sed -i 's#http://deb.debian.org#https://deb.debian.org#' /etc/apt/sources.list.d/debian.sources \
      && echo 'Acquire::https::CaInfo "/run/secrets/vf_ca";' > /etc/apt/apt.conf.d/99vf-ca; fi \
 && apt-get update && apt-get install -y --no-install-recommends git ca-certificates bash procps grep gawk sed \
      coreutils bsdextrautils iproute2 net-tools dnsutils socat openssl \
 && git init -q /opt/testssl && cd /opt/testssl && git remote add origin "$REPO" \
 && git fetch -q --depth 1 origin "$COMMIT" && git checkout -q FETCH_HEAD && test "$(git rev-parse HEAD)" = "$COMMIT" \
 && rm -rf .git && apt-get purge -y git && apt-get autoremove -y && rm -rf /var/lib/apt/lists/* \
 && rm -f /etc/apt/apt.conf.d/99vf-ca && sed -i 's#https://deb.debian.org#http://deb.debian.org#' /etc/apt/sources.list.d/debian.sources
USER 65532:65532
ENTRYPOINT ["/opt/testssl/testssl.sh"]
