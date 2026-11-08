# Tool Fabric lab

The [Tool Fabric](../../docs/specs/tool-fabric.md) runs third-party tools as sensors in a sandbox with no network except vf's scoped egress proxy. This directory has a tool built from this repository, to prove the sandbox end to end, and the catalog of pinned third-party tools.

## Images

```bash
docker build -t vf/fabric-relay:dev crates/vf-fabric-relay
```

```bash
docker build -t vf/probe:dev lab/fabric/vf-probe
```

Both are `std`-only Rust with no dependencies, so they build offline.

## The sandbox test

```bash
VF_FABRIC_DOCKER=1 cargo test -p vf-fabric --test sandbox
```

It runs `vf-probe` against a twin on an ephemeral port and checks that:

- in-scope reads go through the kernel, and the tool's output becomes leads (endpoint, status, size), with no credential;
- an out-of-scope URL never becomes argv, and when the tool goes there on its own (a crawler following a link, a wrong flag), the egress proxy refuses it, the outside server gets no connection, and no lead is made from the refusal;
- `vf-probe --direct` (ignoring the proxy) reaches nothing: not the target, not the host's Docker bridge where a server listens on `0.0.0.0`, not the internet;
- a hung tool is killed at its timeout, and nothing of it is left running;
- an offline (C0) tool has no network at all, can't write to its read-only input, and its report comes from `/out`, with the secret it found withheld;
- leads go into a scorecard and a verdict moves the tool's precision.

Without the images it skips; with `VF_FABRIC_DOCKER=1` (as in CI) a missing image fails it.

## Manifests here

| Manifest | Class | What |
|---|---|---|
| `vf-probe.tool.toml` | C2 | HTTP prober with httpx-format JSON Lines, through `HTTP_PROXY`; `--direct` ignores the proxy (to prove it can't) |
| `vf-probe-secrets.tool.toml` | C0 | the same image's offline mode: AWS-style key ids in `/input`, a gitleaks-format report in `/out` |

## Catalog (`catalog/`)

14 tools, each pinned to the commit of its latest stable release tag (read from the repository's refs) with its license read from that commit's `LICENSE` file. Every manifest is checked by `vf fabric validate` and `tests/catalog.rs` (pinned, a recipe that exists, proxy flags for networked tools, no URL for offline ones, out-of-scope arguments refused). Data the recipes pull in (SecLists wordlists, nuclei-templates) is pinned the same way; wordlists are checked by SHA-256.

| Tool | Version | License | Class | Parser |
|---|---|---|---|---|
| httpx | 1.12.0 | MIT | C2 | `httpx` |
| katana | 1.8.0 | MIT | C2 | `katana` |
| ffuf | 2.3.0 | MIT | C2 | `ffuf` |
| feroxbuster | 2.13.1 | MIT | C2 | `feroxbuster` |
| nuclei (safe templates, nuclei-templates 10.5.1) | 3.11.1 | MIT | C2 | `nuclei` |
| x8 | 4.3.0 | GPL-3.0 | C2 | `x8` |
| testssl.sh | 3.2.5 | GPL-2.0 | C2 | `testssl` |
| subfinder | 2.17.0 | MIT | C1 | `subfinder` |
| gau | 2.2.4 | MIT | C1 | `urls` |
| gitleaks | 8.30.1 | MIT | C0 | `gitleaks` |
| trufflehog (verification off) | 3.99.8 | AGPL-3.0 | C0 | `trufflehog` |
| trivy | 0.76.1 | Apache-2.0 | C0 | `sarif` |
| grype | 0.121.1 | Apache-2.0 | C0 | `sarif` |
| osv-scanner | 2.7.0 | Apache-2.0 | C0 | `sarif` |

Building third-party code is the operator's decision. To build one:

```bash
vf fabric build lab/fabric/catalog/katana.tool.toml
```

This prints the `docker build` command (recipe, pinned repository and commit, build arguments). Add `--yes` to run it. Behind a TLS-inspecting proxy, add `--ca-bundle <file>`: the bundle is mounted as a build secret for the fetching steps, it never becomes part of the image, and verification stays on. Where builds must go through a proxy, add `--proxy http://host:port`: it's passed as Docker's predefined proxy arguments (never in the image history), a loopback proxy builds with the host's network, and Debian-based recipes switch apt to the HTTPS mirror verified against the CA bundle.

**Status (2026-11-09, built on the owner's machine with the operator's go-ahead):**

| State | Tools |
|---|---|
| Built from their pinned commits | all 14: httpx, katana, subfinder, gau, gitleaks, trufflehog, nuclei, trivy, osv-scanner, feroxbuster, ffuf, x8, grype, testssl |
| Run in the sandbox against the twin (`crates/vf-fabric/tests/real_tools.rs`, `VF_FABRIC_REAL=1`) | httpx, katana, ffuf, feroxbuster (4,800 requests, the `/lab/` out-rule refused), nuclei (Apache technology templates: "Apache Detection" from the bundle's `Server` header), x8 |
| Run in the sandbox offline (no network at all) | gitleaks and trufflehog (the planted key's location, never the key), grype, trivy and osv-scanner (lodash 4.17.15's advisories, CVE-2021-23337 among them) |
| Not run yet | testssl needs a TLS target and DNS egress (it resolves names itself); subfinder and gau are C1 and query public sources about the scope's domains, which a lab on 127.0.0.1 doesn't have |

Running them found four defects the catalog had carried since it was written:
- **nuclei**: `-exclude-type` named `network`, which nuclei 3.11.1 doesn't know (it's `tcp`): every run exited 2 before sending anything.
- **feroxbuster, x8**: Rust binaries need `libgcc_s`, which `distroless/base` lacks: they exited 127. `rust.Dockerfile` now uses `distroless/cc`.
- **osv-scanner**: the baked-in database was empty. The recipe "downloaded" databases by scanning an empty directory, which needs none, and `|| true` hid it; a lockfile without `resolved`/`integrity` doesn't help either (osv-scanner skips unresolved npm packages). The recipe now scans one real manifest per ecosystem and fails unless an offline scan names lodash's advisory and every database is there.
- **trivy**: none; it ran first time.

Until a tool has been run against the twin lab in the sandbox, treat its flags as unverified: a wrong flag fails the run, and can't widen what the tool reaches.

C1 tools need the sources they query listed in the signed scope:

```toml
[passive]
sources = ["https://crt.sh/", "https://web.archive.org/"]
```
