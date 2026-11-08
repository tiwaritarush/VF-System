# osv-scanner from source at the pinned commit, with OSV's offline databases fetched at build time. osv-scanner
# downloads a database only for the ecosystems a scan finds, so the build scans one small manifest per
# ecosystem (npm, PyPI, Go, crates.io, Packagist) with --download-offline-databases. The npm lockfile needs
# `resolved` and `integrity`: without them osv-scanner treats the package as unresolved and skips it, and so
# never fetches npm's database (an empty directory, likewise, fetches nothing). The build then scans the npm
# lockfile again with --offline (no downloads) and fails unless it names lodash 4.17.15's advisory and every
# database is there. It runs with --offline.
ARG GO_IMAGE=golang:1.26-bookworm
FROM ${GO_IMAGE} AS build
ARG REPO
ARG COMMIT
ARG PKG=./cmd/osv-scanner
ENV CGO_ENABLED=0 GOFLAGS=-trimpath GOTOOLCHAIN=auto
WORKDIR /src
RUN --mount=type=secret,id=vf_ca,required=false if [ -s /run/secrets/vf_ca ]; then export SSL_CERT_FILE=/run/secrets/vf_ca GIT_SSL_CAINFO=/run/secrets/vf_ca CARGO_HTTP_CAINFO=/run/secrets/vf_ca; fi \
 && git init -q . && git remote add origin "$REPO" && git fetch -q --depth 1 origin "$COMMIT" \
 && git checkout -q FETCH_HEAD && test "$(git rev-parse HEAD)" = "$COMMIT"
RUN --mount=type=secret,id=vf_ca,required=false if [ -s /run/secrets/vf_ca ]; then export SSL_CERT_FILE=/run/secrets/vf_ca GIT_SSL_CAINFO=/run/secrets/vf_ca CARGO_HTTP_CAINFO=/run/secrets/vf_ca; fi \
 && go build -ldflags="-s -w -buildid=" -o /out/tool "$PKG"
WORKDIR /seed
RUN mkdir -p npm rest \
 && printf '%s' '{"name":"seed","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"seed","version":"1.0.0","dependencies":{"lodash":"4.17.15"}},"node_modules/lodash":{"version":"4.17.15","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz","integrity":"sha512-8xOcRHvCjnocdS5cpwXQXVzmmh5e5+saE2QGoeQmbKmRS6J3VQppPOIt0MnmE+4xlZoumy0GPG0D0MVIQbNA1A=="}}}' >npm/package-lock.json \
 && printf 'requests==2.32.3\n' >rest/requirements.txt \
 && printf 'module seed\n\ngo 1.22\n\nrequire golang.org/x/text v0.14.0\n' >rest/go.mod \
 && printf 'version = 3\n\n[[package]]\nname = "serde"\nversion = "1.0.200"\n' >rest/Cargo.lock \
 && printf '%s' '{"packages":[{"name":"monolog/monolog","version":"2.9.3"}],"packages-dev":[]}' >rest/composer.lock
# Exit 0 (no vulnerabilities) and 1 (some) both mean a scan ran; anything else is a failure.
RUN --mount=type=secret,id=vf_ca,required=false if [ -s /run/secrets/vf_ca ]; then export SSL_CERT_FILE=/run/secrets/vf_ca GIT_SSL_CAINFO=/run/secrets/vf_ca CARGO_HTTP_CAINFO=/run/secrets/vf_ca; fi \
 && rc=0 && OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/db \
    /out/tool scan source --recursive --offline-vulnerabilities --download-offline-databases /seed || rc=$? \
 && test "$rc" -le 1 \
 && rc=0 && OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY=/db /out/tool scan source --recursive --offline /seed/npm >/seed/npm.out 2>&1 || rc=$? \
 && test "$rc" -le 1 && grep -q "GHSA-35jh-r3h4-6jhm" /seed/npm.out \
 && for e in npm PyPI Go crates.io Packagist; do test -s "/db/osv-scalibr/$e/all.zip" || { echo "no $e database" >&2; exit 1; }; done \
 && find /db -name '*.zip' -exec ls -l {} +

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/tool /tool
COPY --from=build --chmod=0555 /db /db
ENTRYPOINT ["/tool"]
