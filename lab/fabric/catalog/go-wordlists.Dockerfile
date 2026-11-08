# A Go content-discovery tool plus pinned wordlists (SecLists 2026.2, MIT), checked by SHA-256.
ARG GO_IMAGE=golang:1.26-bookworm
FROM ${GO_IMAGE} AS build
ARG REPO
ARG COMMIT
ARG PKG=.
ENV CGO_ENABLED=0 GOFLAGS=-trimpath GOTOOLCHAIN=auto
WORKDIR /src
RUN --mount=type=secret,id=vf_ca,required=false if [ -s /run/secrets/vf_ca ]; then export SSL_CERT_FILE=/run/secrets/vf_ca GIT_SSL_CAINFO=/run/secrets/vf_ca CARGO_HTTP_CAINFO=/run/secrets/vf_ca; fi \
 && git init -q . && git remote add origin "$REPO" && git fetch -q --depth 1 origin "$COMMIT" \
 && git checkout -q FETCH_HEAD && test "$(git rev-parse HEAD)" = "$COMMIT"
RUN --mount=type=secret,id=vf_ca,required=false if [ -s /run/secrets/vf_ca ]; then export SSL_CERT_FILE=/run/secrets/vf_ca GIT_SSL_CAINFO=/run/secrets/vf_ca CARGO_HTTP_CAINFO=/run/secrets/vf_ca; fi \
 && go build -ldflags="-s -w -buildid=" -o /out/tool "$PKG"

FROM scratch AS wordlists
ARG SECLISTS=https://raw.githubusercontent.com/danielmiessler/SecLists/145f1f45ba7bc5fd6b3966d3a79bf95654deb20e
ADD --checksum=sha256:47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a ${SECLISTS}/Discovery/Web-Content/common.txt /wordlists/common.txt
ADD --checksum=sha256:06e1ac7b390c17eb9e0da416d0599c785a1541813daa95b01c676bc92d55185f ${SECLISTS}/Discovery/Web-Content/raft-small-directories.txt /wordlists/raft-small-directories.txt

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=wordlists --chmod=0555 /wordlists /wordlists
COPY --from=build /out/tool /tool
ENTRYPOINT ["/tool"]
