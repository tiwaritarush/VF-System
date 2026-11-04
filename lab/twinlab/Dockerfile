# Build context: the repository root (the twin lab is a workspace member).
#   docker build -f lab/twinlab/Dockerfile -t vf/twinlab .
FROM rust:1.97.0-slim-bookworm AS build
# Use the image's toolchain as-is; rust-toolchain.toml would make rustup fetch clippy and rustfmt.
ENV RUSTUP_TOOLCHAIN=1.97.0
WORKDIR /src
COPY . .
RUN cargo build --release -p twinlab

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/twinlab /twinlab
EXPOSE 8080
ENTRYPOINT ["/twinlab", "--bind", "0.0.0.0", "--port", "8080"]
