# trivy from source at the pinned commit, with its vulnerability database fetched at build time (the image id
# vf records pins that snapshot). It runs offline: --skip-db-update --offline-scan.
ARG GO_IMAGE=golang:1.26-bookworm
FROM ${GO_IMAGE} AS build
ARG REPO
ARG COMMIT
ARG PKG=./cmd/trivy
ENV CGO_ENABLED=0 GOFLAGS=-trimpath GOTOOLCHAIN=auto
WORKDIR /src
RUN git init -q . && git remote add origin "$REPO" && git fetch -q --depth 1 origin "$COMMIT" \
 && git checkout -q FETCH_HEAD && test "$(git rev-parse HEAD)" = "$COMMIT"
RUN go build -ldflags="-s -w -buildid=" -o /out/tool "$PKG"
RUN /out/tool image --download-db-only --cache-dir /db

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/tool /tool
COPY --from=build /db /db
ENTRYPOINT ["/tool"]
