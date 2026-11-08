# nuclei from source at the pinned commit, with nuclei-templates at a pinned commit baked in (never updated at
# run time: the manifest passes -disable-update-check, and the egress proxy refuses the update hosts anyway).
ARG GO_IMAGE=golang:1.26-bookworm
FROM ${GO_IMAGE} AS build
ARG REPO
ARG COMMIT
ARG PKG=./cmd/nuclei
ARG TEMPLATES=https://github.com/projectdiscovery/nuclei-templates
ARG TEMPLATES_COMMIT
ENV CGO_ENABLED=0 GOFLAGS=-trimpath GOTOOLCHAIN=auto
WORKDIR /src
RUN --mount=type=secret,id=vf_ca,required=false if [ -s /run/secrets/vf_ca ]; then export SSL_CERT_FILE=/run/secrets/vf_ca GIT_SSL_CAINFO=/run/secrets/vf_ca CARGO_HTTP_CAINFO=/run/secrets/vf_ca; fi \
 && git init -q . && git remote add origin "$REPO" && git fetch -q --depth 1 origin "$COMMIT" \
 && git checkout -q FETCH_HEAD && test "$(git rev-parse HEAD)" = "$COMMIT"
RUN --mount=type=secret,id=vf_ca,required=false if [ -s /run/secrets/vf_ca ]; then export SSL_CERT_FILE=/run/secrets/vf_ca GIT_SSL_CAINFO=/run/secrets/vf_ca CARGO_HTTP_CAINFO=/run/secrets/vf_ca; fi \
 && go build -ldflags="-s -w -buildid=" -o /out/tool "$PKG"
WORKDIR /templates
RUN --mount=type=secret,id=vf_ca,required=false if [ -s /run/secrets/vf_ca ]; then export SSL_CERT_FILE=/run/secrets/vf_ca GIT_SSL_CAINFO=/run/secrets/vf_ca CARGO_HTTP_CAINFO=/run/secrets/vf_ca; fi \
 && git init -q . && git remote add origin "$TEMPLATES" && git fetch -q --depth 1 origin "$TEMPLATES_COMMIT" \
 && git checkout -q FETCH_HEAD && test "$(git rev-parse HEAD)" = "$TEMPLATES_COMMIT" && rm -rf .git

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/tool /tool
COPY --from=build --chmod=0555 /templates /nuclei-templates
ENTRYPOINT ["/tool"]
