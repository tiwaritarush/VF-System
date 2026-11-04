# osv-scanner from source at the pinned commit, with OSV's offline databases fetched at build time (by
# scanning an empty directory once with --download-offline-databases). It runs with --offline.
ARG GO_IMAGE=golang:1.26-bookworm
FROM ${GO_IMAGE} AS build
ARG REPO
ARG COMMIT
ARG PKG=./cmd/osv-scanner
ENV CGO_ENABLED=0 GOFLAGS=-trimpath GOTOOLCHAIN=auto
WORKDIR /src
RUN git init -q . && git remote add origin "$REPO" && git fetch -q --depth 1 origin "$COMMIT" \
 && git checkout -q FETCH_HEAD && test "$(git rev-parse HEAD)" = "$COMMIT"
RUN go build -ldflags="-s -w -buildid=" -o /out/tool "$PKG"
RUN mkdir -p /empty /db && OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/db \
    /out/tool scan source --offline-vulnerabilities --download-offline-databases /empty || true

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/tool /tool
COPY --from=build /db /db
ENTRYPOINT ["/tool"]
