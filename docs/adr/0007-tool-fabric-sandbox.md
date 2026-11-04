# ADR 0007: the Tool Fabric sandbox has no network, only a loopback relay into vf

Status: accepted (Phase 3b)

## Context

PLAN §5b requires that "all network traffic leaves through vf's scoped egress proxy" so that "even a third-party tool with a wrong flag can't reach an out-of-scope host". The proxy is part of vf (it holds the kernel and the ledger), so it runs on the host.

The obvious construction is a Docker `--internal` network with the proxy bound on the host side of its bridge. We built and probed that first. An internal network has no route to the internet, but **the host itself is reachable on every port** through the bridge gateway: traffic to the host goes through the host's `INPUT` chain, not `FORWARD`, which is what `--internal` restricts. So a tool that ignored `HTTP_PROXY` could reach any host service on `0.0.0.0` (a database, another lab app, a Docker API on TCP), the default bridge's gateway, and the host's own addresses. Closing that needs host firewall rules per run, root, and care on every Docker variant.

## Decision

Give the tool **no network at all** apart from loopback, and bring the proxy to it over a Unix socket:

- a relay container runs with `--network none`, listening on `127.0.0.1:3128` in its own network namespace, with the host directory holding the egress socket mounted read-only;
- the tool runs with `--network container:<relay>`, sharing that namespace: its only interface is loopback, and the only listener is the relay;
- the relay copies bytes to the socket and does nothing else. The egress proxy on the host is where scope, class, method, budget, pacing, address checks, arming and the ledger live.

The relay is a separate `std`-only crate with no dependencies, so its image builds offline and it's small enough to read in full.

## Consequences

- A tool that ignores the proxy gets "network unreachable" for every non-loopback address, including the host and its bridges. The sandbox test probes `1.1.1.1`, the Docker bridge gateway and a server on `0.0.0.0` directly from inside, and asserts each fails and the server gets no connection.
- No host firewall changes, no privileged helper, no per-run bridge or subnet to allocate and clean up.
- DNS doesn't exist inside the sandbox. Tools that send names to the proxy (absolute-URI requests, `CONNECT host:port`) work; tools that resolve names themselves first fail closed. A DNS egress, if one's ever added, goes through the same kind of relay and the kernel.
- The socket directory is created exclusively (never reusing a path), is searchable but not listable, and the socket is writable so the relay's unprivileged user can connect; it's deleted after the run. A deep working directory falls back to a short one under the temp dir, because a Unix socket path must fit in 108 bytes.
- Unix-socket bind mounts need a Linux Docker host (or a VM that shares the socket's filesystem). Docker Desktop on macOS and Windows is untested.
