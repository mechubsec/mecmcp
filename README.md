<p align="center"><img src="docs/assets/mechub-mark.svg" width="64" alt="mechub mark"></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/core-axiom.svg">
    <img src="docs/assets/core-axiom-light.svg" width="604" alt="Core axiom: Deterministic decides. The model explains. A human approves.">
  </picture>
</p>

<h1 align="center">mecmcp</h1>

<p align="center">
  <a href="https://github.com/mechubsec/mecmcp/releases"><img alt="mecmcp version" src="https://img.shields.io/github/v/release/mechubsec/mecmcp?label=mecmcp&color=BA3909"></a>
  <a href="https://github.com/mechubsec/mecmcp/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/mechubsec/mecmcp/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-393834.svg"></a>
</p>

The shared Rust crates under mechub’s MCP servers for firewalls, networks and virtualization. They handle tokens and permissions, two-person approval, audit records, masking of secrets and safe HTTP serving, so each server only adds its own device connection and tools. This is a library: to run a ready-made server, pick one from the [server list](docs/reference.md#servers-built-on-mecmcp).

## How to install

### Manual

You need Rust 1.89 or newer, a C compiler, and Linux or another Unix system. mecmcp isn’t on crates.io, so add it from GitHub. Name the crates you need and keep them all on the same tag:

```bash
cargo add --git https://github.com/mechubsec/mecmcp --tag v0.43.0 mecmcp-auth mecmcp-transport
```

The [crate map](docs/CRATE-MAP.md) says what each of the eighteen crates does. To install the command-line tools:

```bash
cargo install --locked --git https://github.com/mechubsec/mecmcp --tag v0.43.0 mecmcp-approve mecmcp-audit
cargo install --locked --git https://github.com/mechubsec/mecmcp --tag v0.43.0 --features cli mecmcp-redact
```

### With an AI agent

Paste this into your AI coding agent:

```text
Add the mecmcp crates from https://github.com/mechubsec/mecmcp to my Rust MCP server.
They need Rust 1.89 or newer and a C compiler. Tell me before you install either one.
Read docs/ARCHITECTURE.md and docs/CRATE-MAP.md in that repository, then tell me
which crates my server needs and why.
Run "cargo add --git https://github.com/mechubsec/mecmcp --tag v0.43.0" with those
crate names, keep them all on that tag, and check the result with "cargo check".
Ask me which devices or services the server will manage. Never ask me to paste a
password, token or private key.
Put every change to a device behind mecmcp's plan and approve steps. Don't connect
to a device or listen beyond this computer until I approve it.
```

## How to use

### In your server

This is a complete server with no tools yet. It listens on this computer only and refuses requests for any other host name. It also needs `cargo add rmcp@3 --features server`, `cargo add tokio --features full` and `cargo add tokio-util`.

```rust
use std::time::Duration;

use mecmcp_auth::NoGrant;
use mecmcp_transport::{
    HostOriginPolicy, HttpTransportConfig, LimitsConfig, NoAuthAcknowledgement, TransportIdentity,
    build_streamable_http_router, serve_router,
};
use rmcp::ServerHandler;
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
struct MyServer;

// Add your tools here.
impl ServerHandler for MyServer {}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = HttpTransportConfig::<NoGrant>::unauthenticated(
        TransportIdentity::new("mymcp", "my-mcp-server", "mymcp", ["device"]),
        LimitsConfig::default(),
        HostOriginPolicy::enforced(Vec::<String>::new(), Vec::<String>::new()),
        CancellationToken::new(),
        NoAuthAcknowledgement::operator_allowed_no_auth(),
    );
    let plan = build_streamable_http_router(|| Ok::<_, std::io::Error>(MyServer), config)?;
    serve_router(plan, "127.0.0.1:30030".parse()?, None, Duration::from_secs(10)).await?;
    Ok(())
}
```

To listen on a network, use `HttpTransportConfig::authenticated` with bearer tokens instead. Without them the server refuses to start there.

### Shared flags

Servers that use the `Cli` type from `mecmcp-runtime` all take the same flags. These are the main ones:

| Flag | What it does |
|------|--------------|
| `-f`, `--device-mapping <file>` | The device list. Default `devices.json` |
| `-t`, `--transport <type>` | `stdio` (default) or `streamable-http` |
| `-H`, `--host` and `-p`, `--port` | Where to listen. Default `127.0.0.1` and `30030` |
| `--tokens-file <file>` | The bearer tokens that may connect over HTTP |
| `--tls-cert` and `--tls-key` | Serve over HTTPS |
| `--allowed-host` and `--allowed-origin` | The host names and web origins to accept. Required on a network |
| `--audit-format json` and `--audit-log-file <file>` | Write the audit records as JSON to a file |

### Command-line tools

| Command | What it does |
|---------|--------------|
| `mecmcp-approve` | Signs you in, shows a planned change and approves it |
| `mecmcp-verify` | Checks that audit records are complete and unaltered |
| `mecmcp-redact` | Masks secrets in text, JSON or XML piped through it |

Run any of them with `--help` for its flags. Audit records can support a compliance programme, but using mecmcp doesn’t make a system compliant.

The [reference](docs/reference.md) covers the servers, crates and shared behavior, and lists the other documents.

## Version history

Versions and the features added in each one are in [CHANGELOG.md](CHANGELOG.md). Detailed notes for upgrading from older versions are in [UPGRADING.md](docs/UPGRADING.md).

---

> **Unofficial / community project.** This is an independent project. It is not affiliated with, endorsed by, sponsored by or supported by Hewlett Packard Enterprise, Juniper Networks, Palo Alto Networks, Fortinet, Ubiquiti, Proxmox Server Solutions or Deciso (OPNsense). Product names and trademarks belong to their owners and are used only to say what this software works with. For product support and licensing, contact the vendor.

<p align="center"><sub>a mechub project · <a href="https://github.com/mechubsec">github.com/mechubsec</a></sub></p>
