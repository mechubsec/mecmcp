# Threat model

## What this project does and where untrusted input enters
- mecmcp is a Rust library workspace (18 crates, no binary server of its own) that holds the shared security core for six published MCP servers (rustjunosmcp, rustsdcmcp, rustunifimcp, rustproxmoxmcp, rustmistmcp, rustpanosmcp). A bug here is inherited by every one of them.
- Everything an MCP client or model sends is untrusted, even with a valid token: tool arguments, device names, config payloads. A prompt-injected model is a malicious client holding that token's scopes.
- Untrusted input by crate:
  - mecmcp-transport / mecmcp-http: HTTP requests, `Host` and `Origin` headers (DNS rebinding), `Authorization` bearer tokens, the optional `Mecmcp-Approver-Assertion` / `Mecmcp-Proposer-Assertion` headers.
  - mecmcp-auth: presented bearer tokens, the token file (digest-only store), per-token tool/device scopes.
  - mecmcp-oidc: JWTs (OAuth resource bearer, approver step-up assertions) and JWKS / discovery documents fetched from the identity provider.
  - mecmcp-changeset / mecmcp-approve: change-set proposals, approver identity, plan digests, persisted state files.
  - mecmcp-policy: command strings and tool arguments checked against allow/deny rules.
  - mecmcp-inventory / mecmcp-device: inventory files and device records.
  - mecmcp-secret: secret and credential files (permissions, symlinks, size).
  - mecmcp-redact: device or API output that must be scrubbed and tagged as untrusted before reaching a model.
  - mecmcp-scp / mecmcp-runtime: SSH/SCP transport, remote host keys, file names and paths, CLI flags.
  - mecmcp-openapi: OpenAPI specs and request paths validated against them.
  - mecmcp-audit: audit records, HMAC redaction, hash chain and signing, sink output.
  - mecmcp-server, mecmcp-client, mecmcp-job: MCP server glue, client, background jobs.
- The operator (flags, tokens, inventory at startup) is trusted. Compromise of a managed device is out of scope, but device output is untrusted input.

## Components that matter most / least
- Most: mecmcp-auth, mecmcp-oidc, mecmcp-transport, mecmcp-http (authentication, scope enforcement, Host/Origin checks, JWT/JWKS validation); mecmcp-changeset and mecmcp-approve (two-principal approval, replay protection); mecmcp-policy; mecmcp-secret; mecmcp-redact; mecmcp-scp (host-key verification, path handling); mecmcp-openapi (path validation); mecmcp-audit (HMAC, hash chain, signing).
- Less: mecmcp-client, mecmcp-job, mecmcp-server glue, mecmcp-runtime CLI plumbing, metrics.
- Out of scope: anything under a vendored or third-party directory, the packaging/ and CI/release workflows' internals, and the separate fuzz/ workspace (a harness, not shipped code).

## How to exercise it
- `cargo test --workspace` with the `test-util` features (see the Dockerfile) covers each crate; crates/*/tests/ hold integration tests (for example mecmcp-transport's oauth_resource.rs for audience binding).
- fuzz/fuzz_targets/ has libfuzzer targets (they need nightly and a sanitizer, so they are only compile-checked here).
- docs/THREAT-MODEL.md, docs/OAUTH.md and docs/ARCHITECTURE.md describe the intended guarantees; SECURITY.md lists the vulnerability classes the maintainers want.

## How you rate severity
- Critical: bearer-token or OIDC/JWT validation bypass (signature, issuer, audience, expiry, algorithm confusion); token-scope escape (calling a tool or reaching a device outside the token's grant); approval or two-person bypass, forged or replayed approval, or self-approval where the code forbids it; path traversal or command injection via transport, scp or openapi; SSH host-key or TLS verification bypass in a mode that claims to verify.
- High: secret leakage (redaction failure, tokens or credentials in logs, audit output, errors or Debug output); audit HMAC forgery, hash-chain or signature tampering that goes undetected; timing side channels on token comparison; Host/Origin allowlist bypass; model output deciding or applying a device change.
- Medium: denial of service (unbounded memory, CPU or concurrency, panics reachable from remote input).
- Low or out of scope: issues reachable only through documented insecure options (lab mode waiving the second approver, `AcceptAll` host keys, insecure bind, audit redaction left off, unauthenticated /metrics when enabled) unless they break a documented guarantee of the secure configuration.

## Anything to leave alone
- Documented residual risks in docs/THREAT-MODEL.md (prompt injection itself, "two tokens, not two humans" without strict verified-approver mode, trusted host operator, hosted model providers seeing tool output).
- Known unmaintained-dependency advisories already acknowledged in deny.toml and .cargo/audit.toml.
- Style, lint, or `unwrap` findings in test code.
