# A Rust tool, built from source at its manifest's pinned commit (with its own Cargo.lock), plus pinned
# wordlists (SecLists 2026.2, MIT) checked by SHA-256. No apt: the full rust image already has git,
# pkg-config and libssl-dev, and distroless/base ships glibc, libssl and CA certificates.
ARG RUST_IMAGE=rust:1.97.0-bookworm
FROM ${RUST_IMAGE} AS build
ARG REPO
ARG COMMIT
ARG BIN
WORKDIR /src
RUN --mount=type=secret,id=vf_ca,required=false if [ -s /run/secrets/vf_ca ]; then export SSL_CERT_FILE=/run/secrets/vf_ca GIT_SSL_CAINFO=/run/secrets/vf_ca CARGO_HTTP_CAINFO=/run/secrets/vf_ca; fi \
 && git init -q . && git remote add origin "$REPO" && git fetch -q --depth 1 origin "$COMMIT" \
 && git checkout -q FETCH_HEAD && test "$(git rev-parse HEAD)" = "$COMMIT"
RUN --mount=type=secret,id=vf_ca,required=false if [ -s /run/secrets/vf_ca ]; then export SSL_CERT_FILE=/run/secrets/vf_ca GIT_SSL_CAINFO=/run/secrets/vf_ca CARGO_HTTP_CAINFO=/run/secrets/vf_ca; fi \
 && cargo build --release --locked && cp "target/release/$BIN" /tool

FROM scratch AS wordlists
ARG SECLISTS=https://raw.githubusercontent.com/danielmiessler/SecLists/145f1f45ba7bc5fd6b3966d3a79bf95654deb20e
ADD --checksum=sha256:47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a ${SECLISTS}/Discovery/Web-Content/common.txt /wordlists/common.txt
ADD --checksum=sha256:06e1ac7b390c17eb9e0da416d0599c785a1541813daa95b01c676bc92d55185f ${SECLISTS}/Discovery/Web-Content/raft-small-directories.txt /wordlists/raft-small-directories.txt
ADD --checksum=sha256:91f7e457415ffd0e4278d13887804036b62240a135a022a6fd6e831a7151899f ${SECLISTS}/Discovery/Web-Content/burp-parameter-names.txt /wordlists/burp-parameter-names.txt

# distroless/cc: Rust binaries link libgcc_s for unwinding, which distroless/base lacks.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=wordlists --chmod=0555 /wordlists /wordlists
COPY --from=build /tool /tool
ENTRYPOINT ["/tool"]
