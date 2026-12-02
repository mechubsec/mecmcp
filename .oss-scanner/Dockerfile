# Build and test environment for OSS Scanner. Mirrors .github/workflows/ci.yml
# (job build-test). rust-toolchain.toml pins 1.98.0, which has no rust:*-trixie
# image tag; the 1.98.1 base is used only to run rustup, which installs the
# pinned 1.98.0 (with clippy/rustfmt) before the build goes offline.
FROM rust:1.98.1-trixie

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
RUN rustup toolchain install 1.98.0 --profile minimal -c rustfmt -c clippy \
 && cargo fetch --locked \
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
# The scanner container runs as root, which breaks five tests regardless of the
# code. Four make a file or directory read-only (0400, 0500) and expect the
# write to fail, which root bypasses. signal_reload_with_valid_pid_succeeds
# sends SIGHUP to PID 1, which root is allowed to do and which kills the
# container's init (a non-root run only gets EPERM).
RUN cargo test --locked --workspace \
      --features mecmcp-audit/test-util,mecmcp-changeset/test-util,mecmcp-transport/test-util,mecmcp-runtime/state-cmd \
      -- --skip test_already_0400_not_widened \
         --skip a_device_answer_is_recorded_even_when_local_state_cannot_be_written \
         --skip test_persist_failure_rolls_back_insert \
         --skip test_persist_failure_rolls_back_update \
         --skip signal_reload_with_valid_pid_succeeds \
 && cargo test --locked -p mecmcp-transport \
      --features test-util,verified-approver,oauth-resource \
 && bash tests/check-oauth-docs.sh
