# A Go tool, built from source at its manifest's pinned commit, into a static image with nothing else in it.
# `vf fabric build <manifest>` runs this with REPO, COMMIT and the manifest's [build].args.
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

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/tool /tool
ENTRYPOINT ["/tool"]
