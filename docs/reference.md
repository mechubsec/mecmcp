# mecmcp reference

Detail behind the [README](../README.md): the servers built on mecmcp, the crates, shared behavior and a list of the other documents.

> [!WARNING]
> **An audit trail is evidence, not compliance.** mecmcp's audit events, hash-chained forwarding, approvals and change control produce records that can *support* a compliance programme (SOC 2, PCI DSS, ISO/IEC 27001, NIST and the like). They are **not** a compliance audit, assessment, certification or attestation, and **not legal advice**. Using mecmcp, or any server built on it, does not make a system compliant. Only a qualified assessor or your legal/compliance counsel can decide that.

## Servers built on mecmcp

| Server | Vendor | Device transport | Latest release | Status |
|---|---|---|---|---|
| [`rustjunosmcp`](https://github.com/mechubsec/rustjunosmcp) | Juniper Junos / SRX | NETCONF over SSH (`rustnetconf`) | [![latest release](https://img.shields.io/github/v/release/mechubsec/rustjunosmcp?label=)](https://github.com/mechubsec/rustjunosmcp/releases/latest) | ![status](https://img.shields.io/badge/status-stable-brightgreen) |
| [`rustpanosmcp`](https://github.com/mechubsec/rustpanosmcp) | Palo Alto PAN-OS | HTTPS XML-API | [![latest release](https://img.shields.io/github/v/release/mechubsec/rustpanosmcp?label=)](https://github.com/mechubsec/rustpanosmcp/releases/latest) | ![status](https://img.shields.io/badge/status-beta-yellow) |
| [`rustproxmoxmcp`](https://github.com/mechubsec/rustproxmoxmcp) | Proxmox VE | HTTPS REST API | [![latest release](https://img.shields.io/github/v/release/mechubsec/rustproxmoxmcp?label=)](https://github.com/mechubsec/rustproxmoxmcp/releases/latest) | ![status](https://img.shields.io/badge/status-stable-brightgreen) |
| [`rustsdcmcp`](https://github.com/mechubsec/rustsdcmcp) | Juniper Security Director Cloud | HTTPS REST API | [![latest release](https://img.shields.io/github/v/release/mechubsec/rustsdcmcp?label=)](https://github.com/mechubsec/rustsdcmcp/releases/latest) | ![status](https://img.shields.io/badge/status-stable-brightgreen) |
| [`rustmistmcp`](https://github.com/mechubsec/rustmistmcp) | HPE Juniper Mist | HTTPS REST API | [![latest release](https://img.shields.io/github/v/release/mechubsec/rustmistmcp?label=)](https://github.com/mechubsec/rustmistmcp/releases/latest) | ![status](https://img.shields.io/badge/status-alpha-orange) |
| [`rustunifimcp`](https://github.com/mechubsec/rustunifimcp) | Ubiquiti UniFi Network | HTTPS REST API | [![latest release](https://img.shields.io/github/v/release/mechubsec/rustunifimcp?label=)](https://github.com/mechubsec/rustunifimcp/releases/latest) | ![status](https://img.shields.io/badge/status-beta-yellow) |
| [`rustfortimcp`](https://github.com/mechubsec/rustfortimcp) | Fortinet FortiGate | HTTPS REST API | unreleased | ![status](https://img.shields.io/badge/status-planned-lightgrey) |
| [`rustopnsmcp`](https://github.com/mechubsec/rustopnsmcp) | OPNsense | HTTPS REST API | [![latest release](https://img.shields.io/github/v/release/mechubsec/rustopnsmcp?label=)](https://github.com/mechubsec/rustopnsmcp/releases/latest) | ![status](https://img.shields.io/badge/status-beta-yellow) |
| [`mecfeedmcp`](https://github.com/mechubsec/mecfeedmcp) | Threat-intel feeds (PAN-OS EDL, SRX, FortiGate, OPNsense) | Firewalls pull a versioned HTTPS feed | unreleased | ![status](https://img.shields.io/badge/status-planned-lightgrey) |

Each server keeps only its vendor transport and tools; everything above the
device boundary comes from `mecmcp`, so a hardening fix lands once and reaches
every server on its next release. Status reflects honest maturity:
`rustjunosmcp`, `rustproxmoxmcp` and `rustsdcmcp` are tagged stable, and all run
in the maintainer's lab, not production.

## The crate family

| Crate | Responsibility | Extracted from |
|---|---|---|
| `mecmcp-auth` | Token mint/digest/verify, `tokens.json` load + hot-reload, scopes, grants, caller context | both (union) |
| `mecmcp-audit` | Attribution, audit events, redaction, pluggable sinks | rustjunosmcp |
| `mecmcp-transport` | Streamable-HTTP: host/Origin checks, bearer middleware, rate limits, concurrency + session caps, metrics | rustjunosmcp `limits/` + rustpanosmcp scope preflight |
| `mecmcp-runtime` | CLI skeleton, TLS bootstrap, signals, graceful shutdown | both (union) |
| `mecmcp-policy` | Compiled allow/deny rule engine over command and config subjects | rustjunosmcp `policy.rs` |
| `mecmcp-inventory` | Device registry as a trait — file today, database and NetBox later | both (generalized) |
| `mecmcp-device` | Connection lease/pool, per-device concurrency, cancellation, timeouts | rustjunosmcp |
| `mecmcp-changeset` | Plan → digest → approve → apply → verify, two-principal enforcement, indeterminate recovery | rustpanosmcp `mutation.rs` |
| `mecmcp-secret` | Outbound credential type (zeroizing, unprintable) and hardened env/file loader | new — see #90 |
| `mecmcp-job` | Cancellable job polling: immediate first probe, capped backoff, whole-operation deadline | new — see #90 |
| `mecmcp-http` | Outbound HTTP client: HTTPS-only, no redirects, no proxy autodiscovery (opt-in explicit proxy only), bounded concurrency, whole-request deadline, sensitive headers | new — see #90 |
| `mecmcp-openapi` | Whole-segment path expansion and bounded pagination — rejects, never clamps | new — see #90 |
| `mecmcp-server` | Handler side: tool and target authorization, bounded results, skill serving | new — see #217 |
| `mecmcp-scp` | SCP1 file transfer over SSH for devices without SFTP | new — see #225 |
| `mecmcp-redact` | Masks secrets in tool output before it reaches the model | new — see #386 |
| `mecmcp-oidc` | OIDC discovery, JWKS caching, and JWT verification | new — see #402 |
| `mecmcp-client` | Streamable-HTTP MCP client with bounded responses and terminal-safe text | new — see #637 |
| `mecmcp-approve` | Approver CLI: fresh OIDC login, then a reviewed approval | new — see #500 |

Vendor servers keep their protocol adapters, XML parsers, and vendor workflows.
For `mecmcp-http` specifically, that means endpoint catalogs, header names, payload
schemas, terminal job states, and retry policy stay in the product repository —
the shared crate owns only the transport posture.

## Lab mode

`--lab-mode` (`mecmcp_runtime::cli::LabModeArgs`) means one thing on every
server: two-person approval is off, and the owner's change set is approved as a
`LabMode` waiver with `approver: null`. It lifts no other guard: not protection,
not plane ownership, not direct-commit. A server calls
`ChangesetCoordinator::waive_if_lab_mode` once, at the end of each plan path
after the preview is stored; with lab mode off it leaves the change set `Planned`.

## Remote listeners fail closed

A Streamable HTTP listener bound off-loopback must supply `--allowed-host` and
`--allowed-origin`, and an allowlist of blank strings does not count. An empty
Host allowlist is not "accept whatever the operator forgot to configure" — it is
a DNS-rebinding and Host-confusion surface. `serve_router` refuses such a
listener before it binds, so a server cannot skip the check.

Loopback binds are exempt. A listener on `127.0.0.1` or `::1` is already bounded
by the host, and requiring the flags there would break every stdio and
local-HTTP deployment for nothing.

## The audit trail leaves the host

An audit record that only exists on the machine that produced it is not an audit
trail. Every server emits JSON to a file, and can forward its change-control
evidence to the security event store.

Transport is a **direct, hash-chained write into `ssdf.audit`**, per SSDF's
merged evidence contract — not syslog. Every other link in this chain is
tamper-evident by construction: plan digests bind approvals, approvals name a
distinct principal, `token_verified_fields` separates vouched-for provenance from
asserted. An unchained final hop would discard that guarantee at the point an
auditor relies on it.

Forwarding is off until `--ssdf-audit-endpoint` is set. It carries the
change-control records; the per-call tool audit lines stay in the file on the
host. The standard — including why the cheaper syslog path was rejected — is in
[`docs/AUDIT-FORWARDING-STANDARD.md`](AUDIT-FORWARDING-STANDARD.md).

## Documents

| Document | What it is |
|---|---|
| [`ANALYSIS.md`](../ANALYSIS.md) | Side-by-side teardown of both repos — what is duplicated, what is asymmetric, what stays vendor-specific |
| [`PLAN.md`](../PLAN.md) | Program-level extraction plan: crate map, phase sequencing, decisions, exit criteria (historical — the plan is delivered) |
| [`ROADMAP.md`](../ROADMAP.md) | What "enterprise grade" means at 150 engineers and 4,000 multi-vendor firewalls |
| [`docs/ARCHITECTURE.md`](ARCHITECTURE.md) | How `mecmcp` is put together and how a vendor server sits on top of it — the crate tiers and the request lifecycle |
| [`docs/CRATE-MAP.md`](CRATE-MAP.md) | **Start here for the whole picture.** What each crate does, the dependency graph, and which crates each vendor server actually consumes — with diagrams |
| [`docs/PACKAGING.md`](PACKAGING.md) | How a mechub MCP server is delivered and installed — container base, LXC, README requirements |
| [`docs/AUDIT-FORWARDING-STANDARD.md`](AUDIT-FORWARDING-STANDARD.md) | **Standard.** How every server ships its audit trail off the host: JSON emission rules (normative) and the hash-chained ClickHouse sink (#292) |
| [`docs/superpowers/plans/`](superpowers/plans/) | Executable per-phase implementation plans |
| [`docs/UPGRADING.md`](UPGRADING.md) | Detailed upgrade notes for releases 0.3.8 to 0.10.0 |
