# docker build -t vf/probe:dev lab/fabric/vf-probe
FROM rust:1.97.0-slim-bookworm AS build
ENV RUSTUP_TOOLCHAIN=1.97.0
WORKDIR /src
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release --offline

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/vf-probe /vf-probe
ENTRYPOINT ["/vf-probe"]
