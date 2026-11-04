# A Rust tool, built from source at its manifest's pinned commit (with its own Cargo.lock), plus pinned
# wordlists (SecLists 2026.2, MIT) checked by SHA-256.
FROM rust:1.97.0-slim-bookworm AS build
ARG REPO
ARG COMMIT
ARG BIN
RUN apt-get update && apt-get install -y --no-install-recommends git pkg-config libssl-dev ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN git init -q . && git remote add origin "$REPO" && git fetch -q --depth 1 origin "$COMMIT" \
 && git checkout -q FETCH_HEAD && test "$(git rev-parse HEAD)" = "$COMMIT"
RUN cargo build --release --locked && cp "target/release/$BIN" /tool

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends libssl3 ca-certificates && rm -rf /var/lib/apt/lists/*
ARG SECLISTS=https://raw.githubusercontent.com/danielmiessler/SecLists/145f1f45ba7bc5fd6b3966d3a79bf95654deb20e
ADD --checksum=sha256:47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a ${SECLISTS}/Discovery/Web-Content/common.txt /wordlists/common.txt
ADD --checksum=sha256:06e1ac7b390c17eb9e0da416d0599c785a1541813daa95b01c676bc92d55185f ${SECLISTS}/Discovery/Web-Content/raft-small-directories.txt /wordlists/raft-small-directories.txt
ADD --checksum=sha256:91f7e457415ffd0e4278d13887804036b62240a135a022a6fd6e831a7151899f ${SECLISTS}/Discovery/Web-Content/burp-parameter-names.txt /wordlists/burp-parameter-names.txt
RUN chmod 0444 /wordlists/*
COPY --from=build /tool /tool
USER 65532:65532
ENTRYPOINT ["/tool"]
