# Build and test environment for OSS Scanner. Mirrors .github/workflows/ci.yml
# (job build-test). Toolchain matches rust-toolchain.toml (1.98.0).
FROM rust:1.98-trixie

ENV DEBIAN_FRONTEND=noninteractive

# clang/cmake: aws-lc-sys (via russh/rustls) and libfuzzer-sys build C code.
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential ca-certificates clang cmake git libssl-dev pkg-config \
    && rm -rf /var/lib/apt/lists/*

COPY . /src
WORKDIR /src

ARG CARGO_BUILD_JOBS=4
ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}

# Everything the build and tests need is fetched before going offline,
# including the separate fuzz/ workspace.
RUN cargo fetch --locked \
 && cargo fetch --locked --manifest-path fuzz/Cargo.toml

ENV CARGO_NET_OFFLINE=true

# Same feature set as the CI test step, plus the verified-approver and
# oauth-resource run, which CI keeps separate (rustls CryptoProvider conflict
# with the otel feature).
RUN cargo build --locked --workspace --all-targets \
      --features mecmcp-audit/test-util,mecmcp-changeset/test-util,mecmcp-transport/test-util,mecmcp-runtime/state-cmd \
 && cargo test --locked --workspace --no-run \
      --features mecmcp-audit/test-util,mecmcp-changeset/test-util,mecmcp-transport/test-util,mecmcp-runtime/state-cmd \
 && cargo test --locked -p mecmcp-transport --no-run \
      --features test-util,verified-approver,oauth-resource \
 && cargo check --locked --manifest-path fuzz/Cargo.toml --bins

# Run the CI test steps. Conformance fixtures (packaging/conformance) shell out
# to `docker build` and are not run here.
RUN cargo test --locked --workspace \
      --features mecmcp-audit/test-util,mecmcp-changeset/test-util,mecmcp-transport/test-util,mecmcp-runtime/state-cmd \
 && cargo test --locked -p mecmcp-transport \
      --features test-util,verified-approver,oauth-resource \
 && bash tests/check-oauth-docs.sh
