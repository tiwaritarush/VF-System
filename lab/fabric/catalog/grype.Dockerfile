# grype from source at the pinned commit, with its vulnerability database fetched at build time. It runs
# offline (GRYPE_DB_AUTO_UPDATE=false in the manifest).
ARG GO_IMAGE=golang:1.26-bookworm
FROM ${GO_IMAGE} AS build
ARG REPO
ARG COMMIT
ARG PKG=./cmd/grype
ENV CGO_ENABLED=0 GOFLAGS=-trimpath GOTOOLCHAIN=auto
WORKDIR /src
RUN git init -q . && git remote add origin "$REPO" && git fetch -q --depth 1 origin "$COMMIT" \
 && git checkout -q FETCH_HEAD && test "$(git rev-parse HEAD)" = "$COMMIT"
RUN go build -ldflags="-s -w -buildid=" -o /out/tool "$PKG"
RUN GRYPE_DB_CACHE_DIR=/db /out/tool db update

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/tool /tool
COPY --from=build /db /db
ENTRYPOINT ["/tool"]
