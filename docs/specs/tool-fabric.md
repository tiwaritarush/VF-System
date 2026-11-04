# Tool Fabric (`vf.tool/1`)

Third-party tools as **sensors**, governed by the kernel (PLAN §5b). A tool is a reviewed manifest; it runs in a sandbox with no network except vf's scoped egress proxy; its output is untrusted target data that becomes **leads**, never findings; and every lead is scored per tool and per template by what tests with oracles later concluded.

Implemented by `crates/vf-fabric`, `crates/vf-fabric-relay` and `vf fabric`. Why the sandbox looks the way it does: [ADR 0007](../adr/0007-tool-fabric-sandbox.md).

```
 typed args ─► vf checks them, renders argv ─► sandbox (no network) ─► loopback relay ─► Unix socket
                                                                                           │
                                         vf egress proxy: scope · class · budget · rate ◄──┘
                                         kernel arms each request · vf-http sends it · ledger
                                                         │
                                 stdout or /out/<report> ─► parser ─► Lead (never a Finding) ─► scorecard
```

## The manifest

One TOML file per tool, reviewed like code. Unknown fields are rejected.

```toml
format = "vf.tool/1"

[tool]
name = "katana"                       # [a-z0-9_-], at most 48
version = "1.8.0"
repo = "https://github.com/projectdiscovery/katana"   # or vf:<path> for a tool built from this repository
commit = "35267ac5c8ff1db9694a319d0eb466ed97b0969f"    # the full commit; required for an https:// repo
license = "MIT"
class = "C2"                          # C0–C4; C5 is never accepted
image = "vf-tools/katana:1.8.0"
entrypoint = ["/tool"]
fixed = ["-jsonl", "-silent", "-proxy", "http://127.0.0.1:3128"]   # always passed, before the typed args
env = { HOME = "/tmp" }               # fixed environment; never a proxy variable (vf sets those)

[[arg]]
name = "target"
type = "url"                          # url | int | bool | enum | text | path | domain
required = true
repeat = true
render = ["-u", "{value}"]

[parser]
format = "katana"                     # see Parsers
file = "/out/report.json"             # optional: read this file instead of stdout

[limits]
rate = 5                              # requests (or tunnels) per second through the egress proxy
timeout_s = 900                       # then the container is killed
memory = "256m"
cpus = "0.5"
pids = 128
max_requests = 2000                   # per run; the scope's max_requests applies too

[build]
recipe = "lab/fabric/catalog/go.Dockerfile"   # gets REPO and COMMIT as build arguments
args = { PKG = "./cmd/katana" }

[[build.input]]                       # every other pinned input the recipe pulls in
name = "seclists"
repo = "https://github.com/danielmiessler/SecLists"
commit = "145f1f45ba7bc5fd6b3966d3a79bf95654deb20e"
license = "MIT"
```

### Typed arguments

Nothing writes a command line. A caller (a person, later the Method Engine or a model) fills typed arguments; vf checks them and renders the argv.

| Type | Accepted | Rendered as |
|---|---|---|
| `url` | `http`/`https`, **in the signed scope** (an `out` rule excludes it) | the normalized URL |
| `domain` | a DNS name the scope covers (`http(s)://<domain>/` is in scope) | the name, lowercased |
| `int` | an integer within `min`/`max` | decimal |
| `bool` | `true`/`false` | `render` when true, nothing when false |
| `enum` | one of `values` | the value |
| `text` | at most 512 characters, no control characters, **not starting with `-`** (no smuggled flags) | the text |
| `path` | an existing directory, for a **C0** tool only, at most one per manifest | `/input` (mounted read-only) |

An argument the manifest doesn't declare is refused, as is a second value for one without `repeat`. A C0 tool can't take a URL.

## Capability classes

| Class | Network | Needs |
|---|---|---|
| C0 offline | **none** (`--network none`, no relay, no proxy) | the scope allows C0 |
| C1 passive | only the public sources the signed scope lists under `[passive]`, anonymous `GET`/`HEAD` | the scope allows C1 |
| C2 active, read-only | the target, in scope, `GET`/`HEAD` only, as `anonymous` | the scope allows C2; the kernel armed |
| C3 intrusive | as C2 | the scope allows C3 **and** a named person approves the run (`--approved-by`) |
| C4 high risk | as C2 | the scope allows C4 and sets `policy.allow_high_risk`, **and** a named approval |
| C5 destructive / DoS | never | a manifest with C5 doesn't load |

A tool never holds a credential: the proxy drops `Authorization`, `Cookie`, `Proxy-Authorization` and hop-by-hop headers, the kernel arms every request as `anonymous`, and the HTTP client behind the proxy has an empty vault.

## The sandbox

Two containers per run, both `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, user `65532`, with memory, CPU and process limits:

1. **The relay** (`vf/fabric-relay`, from `crates/vf-fabric-relay`: about 80 lines of `std`, no dependencies) runs with `--network none`. It listens on `127.0.0.1:3128` inside its own network namespace and copies each connection to vf's egress proxy over a Unix socket mounted read-only from the host. It parses and decides nothing.
2. **The tool** runs with `--network container:<relay>`: it shares the relay's namespace, so the only interface it can see is loopback, and the only thing listening there is the relay. `HTTP_PROXY`, `HTTPS_PROXY` and `ALL_PROXY` (both cases) point at the relay; `NO_PROXY` is empty.

There is no bridge, gateway or route. A tool that ignores the proxy gets "network unreachable" for every address that isn't loopback, including the host and its Docker bridge, where a server on `0.0.0.0` would otherwise answer. A C0 tool gets no relay at all.

Mounts: the input directory (C0) read-only at `/input`; for a manifest with `parser.file`, a fresh directory at `/out` (its parent is private to vf's user) that's read once after the run, capped at 64 MiB, then deleted. `/tmp` is a 64 MiB `noexec` tmpfs.

`timeout_s` kills the tool's container. `vf fabric kill <run>` or `vf fabric kill --all` is the kill switch: it stops every container labeled `vf.fabric.run`.

## The egress proxy

`vf_fabric::egress`, one per run, holding the run's kernel (armed for the run), a `vf-http` client and the run's ledger.

- **Plain HTTP** (absolute-URI requests): the URL must be in scope (or, for a C1 tool, a declared passive source); `GET` and `HEAD` only; budget and pacing; then the kernel authorizes it, `vf-http` sends it (checked DNS, the connection pinned to the checked address, no redirects followed: the tool sees the 3xx and its next request comes back through the proxy), and the response goes back with a fresh `content-length`.
- **`CONNECT host:port`** (HTTPS): the origin must be in scope (or a declared passive origin for C1); the name is resolved once, every address is checked (`check_resolved_ip`: metadata, link-local and, for an authorized scope, private ranges are refused), the tunnel goes to the checked address, and the kernel arms it. The proxy can't see inside TLS, so method policy applies to plain HTTP only; that's what C2's "read-only" means for HTTPS (and why a write-capable tool is C3).
- **Anything else** (an origin-form request, a write, out of scope, budget spent): `403` with `x-vf-egress: refused`, an `egress_blocked` note in the ledger, and the URL (or `host:port`) recorded as refused.

## Leads

Parsers turn output into `Lead { id, tool, template, kind, target, summary, provenance }`. Every string is sanitized (control characters removed, 300 characters at most) and tagged `untrusted: target content via <tool>`. There's no conversion from a lead to a finding: a lead becomes a test with an oracle and goes through the gates like anything else.

A lead about something the proxy refused, or about an `http(s)` URL outside the scope, is dropped (a tool's report of a `403` from vf's proxy is about vf, not the target). Secrets are reported by location and rule only: the parsers never keep the secret itself.

| Parser | Tools | Lead kind |
|---|---|---|
| `httpx` | httpx, vf-probe | `endpoint` |
| `ffuf` | ffuf | `path` |
| `feroxbuster` | feroxbuster | `path` |
| `katana` | katana | `route` |
| `nuclei` | nuclei | `template_match` (template = the nuclei template id) |
| `x8` | x8 | `parameter` |
| `testssl` | testssl.sh (LOW and above) | `tls_issue` |
| `subfinder` | subfinder | `host` (to add to the scope, or not) |
| `urls` | gau, any URL list | `archived_url` |
| `gitleaks` | gitleaks, vf-probe-secrets | `secret` (location only) |
| `trufflehog` | trufflehog | `secret` (location only, unverified) |
| `sarif` | trivy, grype, osv-scanner, any SARIF tool | `code_issue` |

## Scorecards

`vf_fabric::score::Scorecard` (SQLite): every lead once (by id: sha-256 over tool, template and target), and its verdict when a test with an oracle confirms or refutes it. `ranked()` orders tools and templates by Laplace-smoothed precision, `(confirmed + 1) / (confirmed + refuted + 2)`, so a template whose leads are always refuted sinks and one that's confirmed rises. The Brain (Phase 4b) uses this to choose what to run; demotion under champion/challenger is part of that phase.

## Ledger

Every run writes, in order: `fabric_run` (tool, version, repo, commit, image and **image id**, relay image id, class, argv, input, approval), then a `request`/`response` pair for every request through the proxy and an `egress_blocked` note for every refusal (`tunnel_closed` for tunnels), then `fabric_done` (exit, lead ids, counts) or `fabric_failed` (the error).

## CLI

```bash
vf fabric validate lab/fabric/catalog/katana.tool.toml
```

```bash
vf fabric run lab/fabric/vf-probe.tool.toml --scope scope.toml --trusted trusted --arg target=http://127.0.0.1:8081/docs/roles --scores .vf/fabric/scores.sqlite
```

```bash
vf fabric verdict 2234eb851b03a4e6 refuted --db .vf/fabric/scores.sqlite
```

```bash
vf fabric scores --db .vf/fabric/scores.sqlite
```

```bash
vf fabric kill --all
```

```bash
vf fabric build lab/fabric/catalog/katana.tool.toml
```

`vf fabric build` prints the reproducible `docker build` for the manifest's recipe and runs it only with `--yes`: building third-party code is the operator's decision. `run` takes `--approved-by <name>` for C3 and C4 tools.

## Not yet

- Third-party tools built and run in the sandbox: the 14 catalog manifests are pinned and validated, the sandbox is proven end to end with `vf-probe`; building third-party code needs the operator's go-ahead (`vf fabric build … --yes`). Tools that resolve names themselves before using a proxy (httpx's own resolver, testssl.sh) will fail closed in the sandbox until vf offers a DNS egress.
- DNS egress (dnsx, naabu-style tools) and SOCKS: not offered; such tools can't reach anything.
- SBOM, `osv-scanner` scan and signature verification of built images, and quarantine with golden tests before a new tool version replaces the old one (PLAN §5b supply chain).
- Principal tokens injected per run for authenticated tool runs (PLAN allows it; v1 runs every tool as `anonymous`).
