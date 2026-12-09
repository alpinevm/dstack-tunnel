# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends cmake \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src

RUN cargo build --release --locked --bin dstack-tunnel \
    && strip /src/target/release/dstack-tunnel

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /src/target/release/dstack-tunnel /usr/local/bin/dstack-tunnel

ENTRYPOINT ["/usr/local/bin/dstack-tunnel"]
