# testssl.sh at the pinned commit on Debian, with the tools it calls. It runs as an unprivileged user.
FROM debian:bookworm-slim
ARG REPO
ARG COMMIT
RUN --mount=type=secret,id=vf_ca,required=false if [ -s /run/secrets/vf_ca ]; then export SSL_CERT_FILE=/run/secrets/vf_ca GIT_SSL_CAINFO=/run/secrets/vf_ca CARGO_HTTP_CAINFO=/run/secrets/vf_ca; fi \
 && apt-get update && apt-get install -y --no-install-recommends git ca-certificates bash procps grep gawk sed \
      coreutils bsdextrautils iproute2 net-tools dnsutils socat openssl \
 && git init -q /opt/testssl && cd /opt/testssl && git remote add origin "$REPO" \
 && git fetch -q --depth 1 origin "$COMMIT" && git checkout -q FETCH_HEAD && test "$(git rev-parse HEAD)" = "$COMMIT" \
 && rm -rf .git && apt-get purge -y git && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*
USER 65532:65532
ENTRYPOINT ["/opt/testssl/testssl.sh"]
